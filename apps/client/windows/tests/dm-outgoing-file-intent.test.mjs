import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { DMTransactionalState } from '../electron/dm-transactional-state.cjs';
import { FriendsPairStore } from '../electron/friends-pair-store.cjs';
import { friendsProfileIdForRoot } from '../electron/friends-root-public.cjs';
import { queueFriendsFileIntent, queueFriendsGalleryIntent, queueFriendsSelectedFileIntent, queueFriendsVoiceIntent,
  openFriendsClipboardFile, withSelectedFile,
  retryFriendsFileIntent, queueFriendsFileRecovery, listFriendsFileIntents, hasPendingFriendsFileIntentFromTransaction,
  readStoredDMOutgoingFile,
  readDMOutgoingGalleryDelivery, observeDMOutgoingGalleryDelivery } from '../electron/dm-outgoing-file-intent.cjs';
import { stageOutgoingDMFile } from '../electron/dm-outgoing-file.cjs';
import { processFriendsFileOutboxPage } from '../electron/dm-relay-file-intent-worker.cjs';
import { processFriendsMediaDeletions } from '../electron/friends-media-cleanup.cjs';
import { beginFriendsMediaPublication, readFriendsMediaPublication } from '../electron/friends-media-publication.cjs';
import { previewReceivedFriendsFile } from '../electron/friends-received-file-store.cjs';
import { createFriendsHistoryService } from '../electron/friends-history-service.cjs';
import { readVerifiedFriendsFile } from '../electron/friends-file-crypto.cjs';
import { friendsFileReadOptions } from '../electron/friends-file-manifest.cjs';

const id = digit => digit.repeat(64);
const profileId = id('a');
const deviceId = id('b');
const peerRoot = Buffer.alloc(32, 15).toString('base64url');
const peerId = friendsProfileIdForRoot(peerRoot);
const local = { profileId, deviceId };
const now = () => 100;
const payload = Buffer.from('synthetic offline attachment');
const peerDevices = [id('1'), id('2')];
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;

async function fixture(t, native) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-file-intent-'));
  const directory = path.join(root, 'media');
  const sourcePath = path.join(root, '[name] fixture.txt');
  await fs.writeFile(sourcePath, payload);
  const database = path.join(root, 'intent.db');
  let saved = new Map();
  let working;
  const open = (mode = 'open') => new DMTransactionalState(native ? native.open(database, Buffer.alloc(32, 22), mode) : {
    begin() { working = new Map(saved); },
    commit() { saved = working; working = undefined; },
    rollback() { working = undefined; },
    get(key) { return working.has(key) ? Buffer.from(working.get(key)) : null; },
    put(key, bytes, unique) {
      if (unique && working.has(key)) throw new Error('fixture duplicate');
      working.set(key, Buffer.from(bytes));
    },
    remove(key) { working.delete(key); },
    listInbox() { return []; },
    listConversationTimeline() { return []; },
    close() {},
  }, profileId);
  let storage = open('initialize');
  t.after(async () => {
    await storage.close();
    for (const name of await fs.readdir(root)) {
      const file = path.join(root, name);
      if (name === 'media') {
        for (const media of await fs.readdir(file)) await fs.unlink(path.join(file, media));
        await fs.rmdir(file);
      } else await fs.unlink(file);
    }
    await fs.rmdir(root);
  });
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  const pair = { localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0,
    revision: 1, changedAtMs: 60, friendSinceMs: 60,
    requests: [{ requestId: id('3'), requestDigest: id('4'), senderProfileId: profileId, recipientProfileId: peerId,
      issuedAtMs: 40, expiresAtMs: 500, status: 'accepted' }] };
  assert.equal(await pairs.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu', pair }), true);
  const getPage = overrides => listFriendsFileIntents({ storage, ...local, ...overrides });
  return { directory, sourcePath, getPage, tx: use => storage.transaction(use),
    readDraft: () => storage.transaction(tx => pairs.readDraftFromTransaction(tx, profileId, peerId, pair.friendSinceMs)),
    writeDraft: text => storage.transaction(tx => pairs.writeDraftFromTransaction(tx, profileId, peerId, pair.friendSinceMs, text)),
    cleanup: () => processFriendsMediaDeletions({ storage, directory, profileId, requireCurrent: () => true }),
    queue: opts => queueFriendsFileIntent({ storage, directory, sourcePath, ...local, peerId, now,
      originAuthorization: id('5'), expectedPairRevision: 1, requireCurrent: () => true, ...opts }),
    queueGallery: opts => queueFriendsGalleryIntent({ storage, directory, ...local, peerId, now,
      originAuthorization: id('5'), expectedPairRevision: 1, requireCurrent: () => true, ...opts }),
    queueSelected: opts => queueFriendsSelectedFileIntent({ storage, directory, ...local, peerId, now,
      originAuthorization: id('5'), expectedPairRevision: 1, requireCurrent: () => true, ...opts }),
    queueVoice: opts => queueFriendsVoiceIntent({ storage, directory, ...local, peerId, now,
      originAuthorization: id('5'), expectedPairRevision: 1, requireCurrent: () => true, ...opts }),
    retry: opts => retryFriendsFileIntent({ storage, directory, ...local, peerId, now,
      originAuthorization: id('5'), expectedPairRevision: 1, requireCurrent: () => true, ...opts }),
    recover: opts => queueFriendsFileRecovery({ storage, directory, now,
      originAuthorization: id('5'), expectedPairRevision: 1, requireCurrent: () => true, ...opts }),
    dispatch: opts => processFriendsFileOutboxPage({ storage, local, directory, now, mayProceed: () => true, ...opts }),
    async reopen() { await storage.close(); storage = open(); },
  };
}

async function queueAndDeliver(t, native) {
  const f = await fixture(t, native);
  assert.equal(await f.tx(tx => hasPendingFriendsFileIntentFromTransaction(tx, local)), false);
  const { messageId, status } = await f.queue();
  assert.equal(status, 'queued');
  assert.equal(await f.tx(tx => hasPendingFriendsFileIntentFromTransaction(tx, local)), true);
  const readStatus = async () => (await f.tx(tx => tx.readOutgoingHistory({ profileId, peerId, messageId, nowMs: now() }))).deliveryStatus;
  assert.equal(await readStatus(), 'queued');
  const { items: [queued] } = await f.getPage();
  assert.equal(queued.messageId, messageId);
  const file = await fs.readFile(path.join(f.directory, `${queued.fileId}.sealed`));
  assert.equal(file.includes(payload), false);
  assert.equal(file.length, payload.length + 16);
  await fs.unlink(f.sourcePath);
  assert.equal((await f.dispatch({ now: () => 1, resolveTargets: () => assert.fail('stale clock must not resolve') })).deferred, 1);
  const stages = [];
  const diagnose = (stage, code) => stages.push([stage, code]);
  assert.equal((await f.dispatch({ resolveTargets: () => null, diagnose })).deferred, 1);
  assert.deepEqual(stages, [['targets', 'unavailable']]);

  const routes = peerDevices.map(deviceId => ({ deviceId, recipientAuthorization: id('6'), expiresAtMs: 300,
    relay: { expected: { ...local, relayId: id('7'), generationId: id('8') } }, bindCrypto: () => ({}),
    withCurrent: callback => callback(), requireCurrent: () => true, supportsRecipient: () => true }));
  const attempted = [];
  let loseReply = true;
  const accepted = [];
  const options = { resolveTargets: () => routes,
    async deliver({ storage, address, fileId, originAuthorization, trackHistory, expiresAtMs }) {
      assert.equal(fileId, queued.fileId);
      assert.equal(originAuthorization, id('5'));
      assert.equal(trackHistory, true);
      attempted.push(address);
      if (loseReply) return { status: 'retry' };
      await storage.transaction(async tx => {
        await tx.saveOutgoing(address, Buffer.of(41));
        await tx.linkOutgoingFileHistoryTransfer(address, { messageId, expiresAtMs });
      });
      accepted.push(address);
      return { status: 'relay-accepted' };
    },
  };
  assert.equal((await f.dispatch({ ...options, diagnose })).deferred, 1);
  assert.deepEqual(stages.slice(-2), [['delivery', 'retry'], ['delivery', 'retry']]);
  assert.equal(attempted.length, 2);
  await f.reopen();
  loseReply = false;
  assert.equal((await f.dispatch(options)).accepted, 2);
  assert.deepEqual(attempted.slice(2), attempted.slice(0, 2));
  assert.equal(await readStatus(), 'relay-accepted');
  await f.tx(tx => tx.markDelivered(accepted[0], id('9')));
  assert.equal(await readStatus(), 'device-delivered');
  assert.equal((await f.dispatch(options)).deferred, 1);
  assert.equal(attempted.length, 4);
  assert.equal((await f.getPage()).items.length, 1);
  await f.tx(tx => tx.markDelivered(accepted[1], id('a')));
  assert.equal((await f.dispatch(options)).delivered, 1);
  assert.equal((await f.getPage()).items.length, 0);
  assert.equal(await readStatus(), 'device-delivered');
}

test('outgoing files survive offline queueing and reopen, keeping exact per-device attempts until receipt', t => queueAndDeliver(t));
test('ordinary file priority spans sealed-file publication and protected intent commit', async t => {
  const f = await fixture(t);
  const events = [];
  const ordinaryPriority = { begin() { events.push('begin'); return () => events.push('done'); } };
  assert.equal((await f.queue({ ordinaryPriority })).status, 'queued');
  assert.deepEqual(events, ['begin', 'done']);
  assert.equal((await f.getPage()).items.length, 1);
});
test('native SQLCipher preserves offline file history and durable per-device attempts', { skip: !nativePath }, t =>
  queueAndDeliver(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('native SQLCipher preserves the single pasted file as an ordinary encrypted attachment with no caption or draft reset',
  { skip: !nativePath }, async t => {
    const f = await fixture(t, createRequire(import.meta.url)(path.resolve(nativePath)));
    await f.writeDraft('Text already typed before paste');
    const input = Uint8Array.from(payload);
    const selected = openFriendsClipboardFile({ name: 'pasted.txt', bytes: input });
    t.after(() => selected.close());
    input.fill(0);
    const result = await f.queueSelected({ selections: [selected] });
    assert.equal(result.status, 'queued');
    assert.equal(result.groupId, undefined);
    await f.reopen();
    assert.equal(await f.readDraft(), 'Text already typed before paste');
    const [item] = (await f.getPage()).items;
    assert.equal(item.group, undefined);
    const { manifest } = await f.tx(tx => readStoredDMOutgoingFile(tx, { profileId, peerId, messageId: item.messageId, nowMs: now() }));
    assert.equal(manifest.file.kind, 'file');
    assert.equal(manifest.file.mediaType, 'application/octet-stream');
    assert.equal(manifest.file.originalName, 'pasted.txt');
    const sealed = await fs.open(path.join(f.directory, item.fileId + '.sealed'), 'r');
    const verified = [];
    try { await readVerifiedFriendsFile(sealed, friendsFileReadOptions(manifest), block => verified.push(Buffer.from(block))); }
    finally { await sealed.close(); }
    assert.deepEqual(Buffer.concat(verified), payload);
  });

test('a gallery retains its complete protected membership and waits for every chosen device to support it', async t => {
  const native = nativePath && createRequire(import.meta.url)(path.resolve(nativePath));
  const f = await fixture(t, native);
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aR5sAAAAASUVORK5CYII=', 'base64');
  await fs.writeFile(f.sourcePath, png);
  const selections = await Promise.all([withSelectedFile(f.sourcePath, () => true), withSelectedFile(f.sourcePath, () => true)]);
  const caption = 'Галерея Paw';
  await f.writeDraft(caption);
  try {
    await assert.rejects(f.queueGallery({ caption: '\u0001'.repeat(2048), selections }), { code: 'DM_FILE_ENVELOPE_INVALID' });
    await assert.rejects(f.queueGallery({ caption, selections: [selections[0], { ...selections[1],
      verify() { throw new Error('member changed'); } }] }), /member changed/);
    assert.equal((await f.getPage()).items.length, 0);
    assert.deepEqual(await fs.readdir(f.directory), []);
    assert.equal(await f.readDraft(), caption);
    const queued = await f.queueGallery({ selections, caption, consumeDraftFriendSinceMs: 60 });
    await f.reopen();
    assert.equal(await f.readDraft(), null);
    const { items } = await f.getPage();
    assert.equal(items.length, 2);
    assert.equal((await fs.readdir(f.directory)).length, 2);
    const ordered = items.sort((left, right) => left.group.index - right.group.index);
    assert.deepEqual(ordered.map(item => item.messageId), queued.messageIds);
    assert.deepEqual(ordered[0].group.members, ordered[1].group.members);
    assert.equal(ordered[0].group.caption, caption);
    assert.equal(Object.hasOwn(ordered[1].group, 'caption'), false);
    const galleryStatus = messageId => f.tx(tx => readDMOutgoingGalleryDelivery(tx, { profileId, peerId, messageId }));
    const observeGalleryDelivery = (intent, outcome, requireCurrent = () => true, deviceIds) =>
      f.tx(tx => observeDMOutgoingGalleryDelivery(tx, { ...intent, profileId, outcome, deviceIds, requireCurrent }));
    assert.equal(await galleryStatus(ordered[0].messageId), 'pending');
    assert.equal(await observeGalleryDelivery(ordered[0], 'verify-audience', undefined, [peerDevices[1]]), null);
    for (const { messageId, group } of ordered) {
      assert.deepEqual((await f.tx(tx => readStoredDMOutgoingFile(tx, { profileId, peerId, messageId, nowMs: now() }))).group, group);
    }

    let peerReady = false;
    const preview = { readJPEG: () => null, supportsPreview: () => true, allowPreviewReplay: () => true };
    const targets = peerDevices.map((deviceId, index) => ({ deviceId, recipientAuthorization: id('6'), expiresAtMs: 300,
      relay: { expected: { ...local, relayId: id('7'), generationId: id('8') } }, bindCrypto: () => ({}),
      withCurrent: callback => callback(), requireCurrent: () => true, supportsRecipient: () => true,
      supportsGallery: () => index === 0 || peerReady, ...(index === 0 && { preview }) }));
    const sends = [];
    const options = { observeGalleryDelivery, resolveTargets: input => { assert.equal(input.gallery, true); return targets; },
      deliver({ address, group, supportsRecipient, preview: qualified }) {
        assert.equal(supportsRecipient(), true);
        assert.equal(qualified, address.recipientDeviceId === peerDevices[0] ? preview : undefined);
        sends.push({ address, group });
        return { status: 'retry' };
      } };
    assert.equal((await f.dispatch(options)).deferred, 2);
    assert.equal(sends.length, 0);
    assert.ok((await f.getPage()).items.every(item => item.attempts.length === 0));
    assert.equal(await galleryStatus(ordered[1].messageId), 'waiting');
    peerReady = true;
    assert.equal((await f.dispatch(options)).deferred, 2);
    assert.equal(sends.length, 4);
    const first = sends.splice(0);
    assert.equal(await galleryStatus(ordered[1].messageId), 'pending');
    assert.equal(await observeGalleryDelivery(ordered[0], 'verify-audience', undefined, [peerDevices[1]]), 'audience-changed');
    await f.reopen();
    assert.equal(await galleryStatus(ordered[1].messageId), 'audience-changed');
    assert.equal(await observeGalleryDelivery(ordered[0], 'verify-audience', () => false, peerDevices), null);
    assert.equal((await f.dispatch({ ...options, resolveTargets: () => [targets[1]] })).deferred, 2);
    assert.equal(await galleryStatus(ordered[1].messageId), 'audience-changed');
    assert.equal(sends.length, 0, 'a later recipient set cannot pick up only the remaining files');
    assert.equal(await observeGalleryDelivery(ordered[0], 'verify-audience', undefined, peerDevices), 'waiting');
    assert.equal((await f.dispatch(options)).deferred, 2);
    assert.deepEqual(sends, first);
    await f.dispatch({ ...options, now: () => 301, resolveTargets: () => assert.fail('an expired gallery should settle before looking up proof') });
    assert.equal((await f.getPage()).items.length, 0);
    for (const messageId of queued.messageIds) {
      const history = await f.tx(tx => tx.readOutgoingHistory({ profileId, peerId, messageId, nowMs: 301 }));
      assert.equal(history.deliveryStatus, 'expired');
      assert.equal(await galleryStatus(messageId), null);
    }
  } finally {
    await Promise.all(selections.map(selected => selected.close()));
  }
});

test('verified gallery routes reserve full replacement cohorts and preserve their exact addresses after reopen', async t => {
  const native = nativePath && createRequire(import.meta.url)(path.resolve(nativePath));
  for (const deviceCount of [10, 9]) await t.test(`${deviceCount} devices`, async t => {
    const f = await fixture(t, native);
    const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aR5sAAAAASUVORK5CYII=', 'base64');
    await fs.writeFile(f.sourcePath, png);
    const selections = await Promise.all([withSelectedFile(f.sourcePath, () => true), withSelectedFile(f.sourcePath, () => true)]);
    try {
      await f.queueGallery({ selections, caption: 'Route switch' });
      let allProven = true;
      const routes = ['a', 'b', 'c'].map((relay, routeIndex) => Array.from({ length: deviceCount }, (_, deviceIndex) => ({
        deviceId: (32 + deviceIndex).toString(16).padStart(64, '0'),
        recipientAuthorization: id(relay), expiresAtMs: 300 + routeIndex,
        relay: { expected: { ...local, relayId: id(relay), generationId: id(String(routeIndex + 1)) } }, bindCrypto: () => ({}),
        withCurrent: callback => callback(), requireCurrent: () => true, supportsRecipient: () => true,
        supportsGallery: () => allProven || deviceIndex !== deviceCount - 1,
      })));
      const handoffs = [];
      const observations = [];
      const dispatch = (targets, expectedCount) => f.dispatch({
        resolveTargets: () => targets,
        observeGalleryDelivery: (intent, outcome, current) => {
          assert.ok(intent.group);
          assert.equal(current(), true);
          observations.push(outcome);
        },
        async deliver({ address, group, relay }) {
          const item = (await f.getPage()).items.find(item => item.group.index === group.index);
          assert.equal(item.attempts.length, expectedCount, 'full cohort is committed before the first handoff');
          assert.equal(item.attempts.find(attempt => attempt.envelopeId === address.envelopeId).relayId, relay.expected.relayId);
          handoffs.push({ address, group });
          return { status: 'retry' };
        },
      });

      await dispatch(routes[0], deviceCount);
      assert.equal(handoffs.length, 2 * deviceCount);
      assert.deepEqual(observations.splice(0), ['pending', 'pending']);
      const original = handoffs.splice(0);
      await f.reopen();

      allProven = false;
      await dispatch(routes[1]);
      assert.deepEqual(handoffs, []);
      assert.deepEqual(observations.splice(0), ['waiting', 'waiting']);
      assert.ok((await f.getPage()).items.every(item => item.attempts.length === deviceCount));
      allProven = true;
      await dispatch(routes[1], 2 * deviceCount);
      const replacement = handoffs.splice(0);
      assert.equal(replacement.length, 2 * deviceCount);
      assert.equal(new Set([...original, ...replacement].map(handoff => handoff.address.envelopeId)).size, 4 * deviceCount);
      assert.deepEqual(replacement.map(handoff => handoff.group), original.map(handoff => handoff.group));
      assert.deepEqual(observations.splice(0), ['pending', 'pending']);

      await f.reopen();
      await dispatch(routes[2]);
      assert.deepEqual(handoffs, [], 'insufficient capacity blocks the entire new cohort');
      assert.deepEqual(observations.splice(0), ['waiting', 'waiting']);
      assert.ok((await f.getPage()).items.every(item => item.attempts.length === 2 * deviceCount));
      await dispatch(routes[1], 2 * deviceCount);
      assert.deepEqual(handoffs.splice(0), replacement);
      await dispatch(routes[0], 2 * deviceCount);
      assert.deepEqual(handoffs.splice(0), original);

      await f.tx(async tx => {
        for (const { address, group } of replacement) {
          await tx.saveOutgoing(address, Buffer.of(41));
          await tx.linkOutgoingFileHistoryTransfer(address, { messageId: group.members[group.index].messageId, expiresAtMs: 301 });
          await tx.markDelivered(address, id('9'));
        }
      });
      assert.equal((await f.dispatch({ resolveTargets: () => assert.fail('durable receipts settle before checking a replacement route') })).delivered, 2);
      assert.equal((await f.getPage()).items.length, 0);
    } finally {
      await Promise.all(selections.map(selected => selected.close()));
    }
  });
});

test('a late authenticated gallery receipt settles a new retry cycle without an available route', async t => {
  const native = nativePath && createRequire(import.meta.url)(path.resolve(nativePath));
  const f = await fixture(t, native);
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aR5sAAAAASUVORK5CYII=', 'base64');
  await fs.writeFile(f.sourcePath, png);
  const selections = await Promise.all([withSelectedFile(f.sourcePath, () => true), withSelectedFile(f.sourcePath, () => true)]);
  const handoffs = new Map();
  const original = { deviceId: peerDevices[0], recipientAuthorization: id('6'), expiresAtMs: 300,
    relay: { expected: { ...local, relayId: id('7'), generationId: id('8') } }, bindCrypto: () => ({}),
    withCurrent: callback => callback(), requireCurrent: () => true, supportsRecipient: () => true, supportsGallery: () => true };
  let at = 100;
  const now = () => at;
  try {
    const { messageIds: [messageId] } = await f.queueGallery({ selections });
    const dispatched = await f.dispatch({ now, resolveTargets: () => [original],
      async deliver({ storage, address, group, expiresAtMs }) {
        const memberId = group.members[group.index].messageId;
        await storage.transaction(async tx => {
          await tx.saveOutgoing(address, Buffer.of(41));
          await tx.linkOutgoingFileHistoryTransfer(address, { messageId: memberId, expiresAtMs });
        });
        handoffs.set(memberId, address);
        return { status: 'relay-accepted' };
      },
    });
    assert.equal(dispatched.accepted, 2);
    at = 300;
    await f.dispatch({ now, resolveTargets: () => assert.fail('expired cohort settled before lookup') });
    assert.equal((await f.getPage()).items.length, 0);

    assert.deepEqual(await f.retry({ now, messageId }), { status: 'queued' });
    await f.reopen();
    assert.deepEqual((await f.getPage()).items[0].attempts, []);
    assert.equal((await f.dispatch({ now, resolveTargets: () => null })).deferred, 1);
    assert.equal((await f.getPage()).items.length, 1, 'a route failure does not retire the unacknowledged retry');

    await f.tx(tx => tx.markDelivered(handoffs.get(messageId), id('9')));
    const settled = await f.dispatch({ now, resolveTargets: () => assert.fail('saved receipts must settle before route lookup') });
    assert.equal(settled.delivered, 1);
    assert.equal(settled.failed, 0);
    assert.equal((await f.getPage()).items.length, 0);
    const selection = { profileId, peerId, messageId };
    assert.equal((await f.tx(tx => tx.readOutgoingHistoryDelivery({ ...selection, nowMs: now() }))).deliveryStatus, 'device-delivered');
    assert.equal(await f.tx(tx => readDMOutgoingGalleryDelivery(tx, selection)), null);
  } finally {
    await Promise.all(selections.map(selected => selected.close()));
  }
});

async function queueVoice(t, native) {
  const f = await fixture(t, native);
  // A bounded WebM header fixture. A native MediaRecorder sample separately
  // checks that the current Chromium recorder produces an accepted stream.
  const audio = Buffer.from('1a45dfa3874282847765626d18538067ff1654ae6b8dae8b8381028686415f4f505553', 'hex');
  const video = Buffer.from(audio);
  video[25] = 1;
  for (const voice of [
    { bytes: video, mediaType: 'audio/webm' },
    { bytes: audio, mediaType: 'audio/ogg' },
    { bytes: new Uint8Array(1_900_001), mediaType: 'audio/webm' },
  ]) await assert.rejects(f.queueVoice({ voice }), { code: 'DM_FILE_QUEUE_UNAVAILABLE' });
  assert.equal((await f.getPage()).items.length, 0);
  await assert.rejects(f.queueVoice({ voice: { bytes: audio, mediaType: 'audio/webm' }, requireCurrent: () => false }),
    { code: 'DM_FILE_QUEUE_UNAVAILABLE' });
  const result = await f.queueVoice({ voice: { bytes: audio, mediaType: 'audio/webm' } });
  assert.equal(result.status, 'queued');
  await f.reopen();
  const { manifest } = await f.tx(tx => readStoredDMOutgoingFile(tx, { profileId, peerId, ...result, nowMs: now() }));
  assert.equal(manifest.file.kind, 'voice');
  const [filename] = await fs.readdir(f.directory);
  assert.match(filename, /^[a-f0-9]{64}\.sealed$/);
  const sealed = await fs.readFile(path.join(f.directory, filename));
  assert.equal(sealed.length, audio.length + 16);
  assert.ok(!sealed.includes(audio));
  const resultPreview = await previewReceivedFriendsFile({ directory: f.directory, manifest,
    direction: 'outgoing', requireCurrent: () => true });
  assert.equal(resultPreview.kind, 'voice');
  assert.equal(resultPreview.mediaType, 'audio/webm');
  assert.deepEqual(Buffer.from(resultPreview.bytes), audio);
  sealed[0] ^= 1;
  await fs.writeFile(path.join(f.directory, filename), sealed);
  await assert.rejects(previewReceivedFriendsFile({ directory: f.directory, manifest,
    direction: 'outgoing', requireCurrent: () => true }), /INTEGRITY/i);
}

test('voice bytes use the existing protected file queue and authenticated preview without a plaintext file', t => queueVoice(t));
test('native SQLCipher reopens the queued voice manifest and verifies signed bytes', { skip: !nativePath }, t =>
  queueVoice(t, createRequire(import.meta.url)(path.resolve(nativePath))));

async function previewOutgoing(t, native) {
  const f = await fixture(t, native);
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aR5sAAAAASUVORK5CYII=', 'base64');
  await fs.writeFile(f.sourcePath, png);
  const { messageId } = await f.queue();
  await fs.unlink(f.sourcePath);
  await f.reopen();
  const logical = { profileId, peerId, messageId, nowMs: now() };
  const read = (changes = {}) => f.tx(tx => readStoredDMOutgoingFile(tx, { ...logical, ...changes }));
  const { manifest } = await read();
  const preview = () => previewReceivedFriendsFile({ directory: f.directory, manifest, direction: 'outgoing', requireCurrent: () => true });
  const result = await preview();
  assert.equal(result.mediaType, 'image/png');
  assert.deepEqual(Buffer.from(result.bytes), png);
  assert.equal(await read({ peerId: id('d') }), null);
  assert.equal(await read({ messageId: id('e') }), null);
  const file = path.join(f.directory, `${manifest.file.fileId}.sealed`);
  const corrupted = await fs.readFile(file);
  corrupted[0] ^= 1;
  await fs.writeFile(file, corrupted);
  await assert.rejects(preview());
  assert.equal(await f.tx(tx => tx.removeOutgoingHistory(logical)), true);
  assert.equal(await read(), null);
  assert.deepEqual(await fs.readdir(f.directory), [path.basename(file)], 'immediate access ends before physical cleanup');
}

test('outgoing preview authenticates the local copy and follows the exact protected history row', t => previewOutgoing(t));
test('native outgoing preview resolves after SQLCipher reopen and is revoked by deletion', { skip: !nativePath }, t =>
  previewOutgoing(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('native queue and media search retain byte-derived attachment types after SQLCipher reopen', { skip: !nativePath }, async t => {
  const f = await fixture(t, createRequire(import.meta.url)(path.resolve(nativePath)));
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aR5sAAAAASUVORK5CYII=', 'base64');
  const gif = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
  // These are bounded container headers. They establish category only.
  const mp4 = Buffer.from('000000186674797069736f6d0000000069736f6d6d703432', 'hex');
  const largerMP4 = Buffer.concat([mp4, Buffer.alloc(70 * 1024, 0x71)]);
  largerMP4.writeUInt32BE(largerMP4.length - mp4.length, mp4.length);
  largerMP4.write('mdat', mp4.length + 4);
  largerMP4.write('prefix boundary', 64 * 1024 - 5);
  const webm = Buffer.from('1a45dfa39f4286810142f7810142f2810442f381084282847765626d4287810442858102', 'hex');
  const badMP4 = Buffer.from(mp4);
  badMP4.writeUInt32BE(mp4.length + 4);
  const otherMP4Type = Buffer.from(mp4);
  otherMP4Type[4] |= 0x80;
  const badWebM = Buffer.from(webm);
  badWebM[4] = 0x81;
  const nestedDocType = Buffer.from('1a45dfa389ec874282847765626d', 'hex');
  const fixtures = [
    ['image-without-extension', png, 'image', 'image/png'],
    ['Container.MP4', mp4, 'video', 'video/mp4'],
    ['large-container.mp4', largerMP4, 'video', 'video/mp4'],
    ['container.webm', webm, 'video', 'video/webm'],
    ['only-name.png', payload, 'file', 'application/octet-stream'],
    ['only-name.mp4', payload, 'file', 'application/octet-stream'],
    ['bad-box.mp4', badMP4, 'file', 'application/octet-stream'],
    ['non-ascii-box.mp4', otherMP4Type, 'file', 'application/octet-stream'],
    ['bad-header.webm', badWebM, 'file', 'application/octet-stream'],
    ['nested-doctype.webm', nestedDocType, 'file', 'application/octet-stream'],
    ['unsupported.gif', gif, 'file', 'application/octet-stream'],
    ['container-without-extension', mp4, 'file', 'application/octet-stream'],
  ];
  const records = [];
  for (const [name, bytes, kind, mediaType] of fixtures) {
    const sourcePath = path.join(path.dirname(f.sourcePath), name);
    await fs.writeFile(sourcePath, bytes);
    const { messageId, status } = await f.queue({ sourcePath });
    assert.equal(status, 'queued');
    await fs.unlink(sourcePath);
    const logical = { profileId, peerId, messageId, nowMs: now() };
    const { manifest } = await f.tx(tx => readStoredDMOutgoingFile(tx, logical));
    const file = path.join(f.directory, `${manifest.file.fileId}.sealed`);
    const sealed = await fs.readFile(file);
    assert.equal(sealed.length, bytes.length + 16);
    assert.equal(sealed.includes(bytes), false);
    records.push({ logical, name, bytes, kind, mediaType, file, sealed });
  }

  await f.reopen();
  const service = createFriendsHistoryService({ readIdentity: async () => ({ profileId }),
    openStore: async () => ({ transaction: f.tx, close: async () => {} }), mayRead: () => true, now });
  t.after(() => service.close());
  for (const kind of ['image', 'video', 'file']) {
    const result = await service.search({ peerId, query: '', cursor: null,
      filters: { fromMs: null, toMs: null, linksOnly: false, senderId: profileId, attachmentKind: kind } });
    assert.equal(result.status, 'ready');
    assert.equal(result.nextCursor, null);
    const expected = records.filter(record => record.kind === kind);
    assert.deepEqual(result.items.map(hit => hit.messageId).sort(), expected.map(record => record.logical.messageId).sort());
    for (const hit of result.items) {
      const record = expected.find(item => item.logical.messageId === hit.messageId);
      assert.equal(hit.text, record.name);
      assert.equal(hit.direction, 'outgoing');
      assert.deepEqual(Object.keys(hit).sort(), ['direction', 'messageId', 'peerId', 'sentAtMs', 'sequence', 'text']);
    }
  }
  for (const { logical, name, bytes, kind, mediaType, sealed, file } of records) {
    const row = await f.tx(tx => tx.readOutgoingHistory(logical));
    assert.deepEqual(row.attachment, { name, bytes: bytes.length, mediaType, kind });
    const { manifest } = await f.tx(tx => readStoredDMOutgoingFile(tx, logical));
    assert.equal(manifest.file.kind, kind);
    assert.equal(manifest.file.mediaType, mediaType);
    if (bytes === largerMP4) {
      const handle = await fs.open(file, 'r');
      try {
        let verified = 0;
        await readVerifiedFriendsFile(handle, friendsFileReadOptions(manifest), (block, { offset }) => {
          assert.deepEqual(block, bytes.subarray(offset, offset + block.length));
          verified += block.length;
        });
        assert.equal(verified, bytes.length);
      } finally {
        await handle.close();
      }
    }
    const preview = await previewReceivedFriendsFile({ directory: f.directory, manifest, direction: 'outgoing',
      requireCurrent: () => true });
    if (kind === 'image' || (kind === 'video' && mediaType === 'video/mp4')) {
      if (kind === 'video') assert.equal(preview.kind, 'video');
      assert.equal(preview.mediaType, mediaType);
      assert.deepEqual(Buffer.from(preview.bytes), bytes);
    } else {
      assert.equal(preview, null);
    }
    assert.deepEqual(await fs.readFile(file), sealed, 'local preview did not replace the sealed copy');
  }
});

test('source and pair validation fail closed before queuing; deletion prevents a new network attempt', async t => {
  const f = await fixture(t);
  await assert.rejects(f.queue({ sourcePath: path.dirname(f.sourcePath) }), { code: 'DM_FILE_QUEUE_UNAVAILABLE' });
  await assert.rejects(f.queue({ expectedPairRevision: 2 }), { code: 'DM_FILE_QUEUE_UNAVAILABLE' });
  await assert.rejects(f.queue({ requireCurrent: () => false }), { code: 'DM_FILE_QUEUE_UNAVAILABLE' });
  assert.equal((await f.getPage()).items.length, 0);
  const { messageId } = await f.queue();
  assert.equal(await f.tx(tx => tx.removeOutgoingHistory({ profileId, peerId, messageId })), true);
  const result = await f.dispatch({ resolveTargets: () => assert.fail('must not resolve deleted item') });
  assert.equal(result.failed, 0);
  assert.equal((await f.getPage()).items.length, 0);
});

test('conclusively expired recipients release their queue slot even before a packet was staged', async t => {
  const f = await fixture(t);
  const { messageId } = await f.queue();
  let at = 100;
  const target = { deviceId: peerDevices[0], recipientAuthorization: id('6'), expiresAtMs: 300,
    relay: { expected: { ...local, relayId: id('7'), generationId: id('8') } }, bindCrypto: () => ({}),
    withCurrent: work => work(), requireCurrent: () => true, supportsRecipient: () => true };
  let attempts = 0;
  const options = { now: () => at, resolveTargets: () => [target],
    deliver: async () => { attempts++; return { status: 'retry' }; } };
  assert.equal((await f.dispatch(options)).deferred, 1);
  at = 300;
  assert.equal((await f.dispatch({ ...options, resolveTargets: () => null })).deferred, 1);
  assert.equal((await f.getPage()).items.length, 1);
  assert.equal((await f.dispatch(options)).deferred, 0);
  assert.equal(attempts, 1);
  assert.equal((await f.getPage()).items.length, 0);
  const history = { profileId, peerId, messageId, nowMs: at };
  assert.equal((await f.tx(tx => tx.readOutgoingHistory(history))).deliveryStatus, 'expired');
  assert.equal((await f.tx(tx => tx.readOutgoingHistoryDelivery(history))).deliveryStatus, 'expired');
});

async function retryExpired(t, native, lateReceipt) {
  const f = await fixture(t, native);
  const { messageId } = await f.queue();
  const { items: [initial] } = await f.getPage();
  const sealedPath = path.join(f.directory, `${initial.fileId}.sealed`);
  const original = await fs.readFile(sealedPath);
  await fs.unlink(f.sourcePath);
  let at = 100;
  let target = { deviceId: peerDevices[0], recipientAuthorization: id('6'), expiresAtMs: 300,
    relay: { expected: { ...local, relayId: id('7'), generationId: id('8') } }, bindCrypto: () => ({}),
    withCurrent: work => work(), requireCurrent: () => true, supportsRecipient: () => true };
  const sends = [];
  const options = { now: () => at, resolveTargets: () => [target],
    async deliver({ storage, address, fileId, expiresAtMs }) {
      assert.equal(fileId, initial.fileId);
      assert.deepEqual(await fs.readFile(sealedPath), original);
      await storage.transaction(async tx => {
        await tx.saveOutgoing(address, Buffer.from(`opaque packet ${sends.length}`));
        await tx.linkOutgoingFileHistoryTransfer(address, { messageId, expiresAtMs });
      });
      sends.push(address);
      return { status: 'relay-accepted' };
    } };
  assert.equal((await f.dispatch(options)).accepted, 1);
  at = 300;
  assert.equal((await f.dispatch(options)).deferred, 0);
  assert.equal((await f.getPage()).items.length, 0);
  if (native && lateReceipt) {
    // Reproduce the previous version's retirement, which removed the intent
    // and had not yet stored a logical locator. The sealed manifest survives.
    await f.tx(async tx => {
      await tx.removeState('dm-outgoing-file-intent', `${profileId}.${initial.fileId}`);
      await tx.removeState('dm-outgoing-file-locator', `${profileId}.${peerId}.${messageId}`);
    });
    await fs.writeFile(path.join(f.directory, `${id('e')}.sealed`), original);
  }
  await f.reopen();
  const retry = { messageId, now: () => at };
  assert.deepEqual(await f.retry({ ...retry, originAuthorization: id('9') }), { status: 'unavailable' });
  const corrupt = Buffer.from(original);
  corrupt[0] ^= 1;
  await fs.writeFile(sealedPath, corrupt);
  assert.deepEqual(await f.retry(retry), { status: 'unavailable' });
  assert.equal((await f.getPage()).items.length, 0);
  await fs.writeFile(sealedPath, original);
  assert.deepEqual(await f.retry(retry), { status: 'queued' });
  assert.deepEqual(await f.retry(retry), { status: 'none' });
  const { items: [current] } = await f.getPage();
  assert.equal(current.messageId, messageId);
  assert.equal(current.fileId, initial.fileId);
  assert.notEqual(current.cycleId, initial.cycleId);
  assert.deepEqual(current.attempts, []);
  const history = () => f.tx(tx => tx.readOutgoingHistoryDelivery({ profileId, peerId, messageId, nowMs: at }));
  assert.equal((await history()).deliveryStatus, 'queued');
  target = { ...target, ...(lateReceipt ? {} : { deviceId: peerDevices[1], recipientAuthorization: id('a') }), expiresAtMs: 600 };
  if (lateReceipt) {
    await f.tx(tx => tx.markDelivered(sends[0], id('9')));
    assert.equal((await f.dispatch(options)).delivered, 1);
    assert.equal(sends.length, 1);
    assert.equal((await f.getPage()).items.length, 0);
    assert.equal((await history()).deliveryStatus, 'device-delivered');
  } else {
    assert.equal((await f.dispatch(options)).accepted, 1);
    assert.equal(sends.length, 2);
    assert.notEqual(sends[0].envelopeId, sends[1].envelopeId);
    assert.equal(sends[1].recipientDeviceId, peerDevices[1]);
    assert.equal((await history()).deliveryStatus, 'relay-accepted');
  }
}

test('manual retry retains the authenticated file and uses only newly verified devices', t => retryExpired(t));
test('native retry recovers a retired legacy locator and suppresses a send after a late receipt', { skip: !nativePath }, t =>
  retryExpired(t, createRequire(import.meta.url)(path.resolve(nativePath)), true));

async function recoverExpiredRecipient(t, native) {
  const f = await fixture(t, native);
  const { messageId } = await f.queue();
  const { items: [initial] } = await f.getPage();
  const logical = { profileId, peerId, messageId };
  const { manifest } = await f.tx(tx => readStoredDMOutgoingFile(tx, { ...logical, nowMs: 100 }));
  const manifestDigest = createHash('sha256').update(JSON.stringify(manifest)).digest('hex');
  const sealedPath = path.join(f.directory, `${initial.fileId}.sealed`);
  const original = await fs.readFile(sealedPath);
  await fs.unlink(f.sourcePath);
  let at = 100;
  const targets = peerDevices.map(deviceId => ({ deviceId, recipientAuthorization: id('6'), expiresAtMs: 300,
    relay: { expected: { ...local, relayId: id('7'), generationId: id('8') } },
    bindCrypto: () => ({ encryptMessage: () => Buffer.from(`opaque packet ${deviceId}`) }),
    withCurrent: work => work(), requireCurrent: () => true, supportsRecipient: () => true }));
  let available = targets;
  let requestedDevice;
  const sent = [];
  const options = { now: () => at, resolveTargets(request) { requestedDevice = request.peerDeviceId; return available; },
    async deliver({ storage, address, fileId, expiresAtMs }) {
      assert.equal(fileId, initial.fileId);
      assert.deepEqual(await fs.readFile(sealedPath), original);
      const binding = { recipientAuthorization: id('6'), reference: { relayId: id('7'), generationId: id('8'),
        objectId: id('e'), routeRevision: 1, expiresAtMs } };
      assert.deepEqual(await stageOutgoingDMFile({ storage, address, manifest, binding, trackHistory: true, now: () => at,
        requireCurrent: () => true, supportsRecipient: () => true, verifySealed: () => true }), { status: 'staged' });
      sent.push(address);
      return { status: 'relay-accepted' };
    } };
  assert.equal((await f.dispatch(options)).accepted, 2);
  const [received, expired] = sent;
  await f.tx(tx => tx.markDelivered(received, id('9')));
  const request = { address: expired, messageId, manifestDigest, now: () => at };
  assert.deepEqual(await f.recover(request), { status: 'none' });
  at = 300;
  assert.deepEqual(await f.recover(request), { status: 'busy' });
  assert.equal((await f.dispatch(options)).deferred, 0);
  assert.equal((await f.getPage()).items.length, 0);
  assert.deepEqual(await f.recover({ ...request, address: received }), { status: 'none' });
  assert.deepEqual(await f.recover({ ...request, manifestDigest: id('a') }), { status: 'none' });
  assert.deepEqual(await f.recover(request), { status: 'queued' });
  await f.reopen();
  assert.deepEqual(await f.recover(request), { status: 'already-queued' });
  assert.equal((await f.tx(tx => tx.readOutgoingHistory({ ...logical, nowMs: at }))).deliveryStatus, 'device-delivered');
  available = [{ ...targets[0], expiresAtMs: 600 }];
  assert.equal((await f.dispatch(options)).deferred, 1);
  assert.equal(requestedDevice, expired.recipientDeviceId);
  assert.equal(sent.length, 2);
  available = targets.map(target => ({ ...target, expiresAtMs: 600 }));
  assert.equal((await f.dispatch(options)).accepted, 1);
  assert.equal(sent[2].recipientDeviceId, expired.recipientDeviceId);
  assert.notEqual(sent[2].envelopeId, expired.envelopeId);
  assert.equal((await f.tx(tx => tx.getOutgoing(received))).receiptDigest, id('9'));
}

test('verified file recovery renews only the expired recipient despite a sibling receipt', t => recoverExpiredRecipient(t));
test('native SQLCipher persists exact one-device file recovery and suppresses replay', { skip: !nativePath }, t =>
  recoverExpiredRecipient(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('native outgoing history removal journals exact media deletion across reopen', { skip: !nativePath }, async t => {
  const f = await fixture(t, createRequire(import.meta.url)(path.resolve(nativePath)));
  const { messageId } = await f.queue();
  const { items: [queued] } = await f.getPage();
  const name = `${queued.fileId}.sealed`;
  assert.equal(await f.tx(tx => tx.removeOutgoingHistory({ profileId, peerId, messageId })), true);
  assert.deepEqual(await fs.readdir(f.directory), [name]);
  await f.reopen();
  assert.equal((await f.tx(tx => tx.readFriendsMediaDeletion({ profileId }))).name, name);
  assert.deepEqual(await f.cleanup(), { removed: 1, more: false });
  assert.deepEqual(await fs.readdir(f.directory), []);
  assert.equal(await f.tx(tx => tx.readFriendsMediaDeletion({ profileId })), null);
});

test('native maintenance reconciles an interrupted publication with no history deletion pending', { skip: !nativePath }, async t => {
  const f = await fixture(t, createRequire(import.meta.url)(path.resolve(nativePath)));
  await fs.mkdir(f.directory);
  const names = { stage: `${id('d')}.pending`, final: `${id('e')}.sealed` };
  await beginFriendsMediaPublication({ transaction: f.tx }, profileId, names);
  const stage = path.join(f.directory, names.stage);
  await fs.writeFile(stage, Buffer.alloc(32, 1), { flag: 'wx' });
  await fs.link(stage, path.join(f.directory, names.final));
  await f.reopen();
  assert.equal(await f.tx(tx => tx.readFriendsMediaDeletion({ profileId })), null);
  assert.deepEqual(await f.cleanup(), { removed: 0, more: false });
  assert.deepEqual(await fs.readdir(f.directory), []);
  assert.equal(await f.tx(tx => readFriendsMediaPublication(tx, profileId)), null);
});
