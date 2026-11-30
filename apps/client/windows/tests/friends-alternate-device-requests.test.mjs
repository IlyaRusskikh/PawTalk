import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import alternate from '../electron/friends-alternate-device-requests.cjs';
import consentIndex from '../electron/friends-consent-revocations.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const id = digit => digit.repeat(64);
const namespace = 'friends-alt-device-requests';
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
const { DMTransactionalState } = transactional;

async function verifyRequestRecovery(t, native) {
  const profileId = id('1');
  const peerId = id('2');
  const anchorDigest = id('3');
  const newDevice = id('4');
  const expiresAtMs = 30_000;
  const nowMs = 10_000;
  const job = { peerProfileId: peerId, localDeviceId: id('5'), peerDeviceId: id('6'), requestId: id('7'),
    requestDigest: id('8'), acceptanceDigest: id('9'), returnBinding: id('a'), pairRevision: 1,
    friendSinceMs: 8000, expiresAtMs, direction: 'outgoing',
    route: { relayId: id('b'), generationId: id('c'), origin: 'https://relay.pawtalk.net', tlsFingerprint: id('d') }, selectionRevision: 1 };
  const oldAuthority = { grantId: 'relay-grant', grantRevision: 1, localRosterHead: id('a'), peerRosterHead: id('b') };
  const binding = consentIndex.acceptedConsentBinding(profileId, job);
  let saved = new Map();
  let pending;
  const directory = native && await mkdtemp(join(tmpdir(), 'pawtalk-alt-request-'));
  const open = mode => new DMTransactionalState(native ? native.open(join(directory, 'friends.db'), Buffer.alloc(32, 17), mode) : {
    begin() { pending = new Map(saved); },
    commit() { saved = pending; },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, bytes) { pending.set(key, Buffer.from(bytes)); },
    remove(key) { pending.delete(key); },
    close() {},
  }, profileId);
  let storage = open('initialize');
  t.after(async () => {
    await storage.close();
    if (directory) await rm(directory, { recursive: true, force: true });
  });
  await storage.transaction(async tx => {
    assert.equal(await consentIndex.trackFriendsConsentFromTransaction(tx, {
      localProfileId: profileId, job, digest: anchorDigest, routeExpiresAtMs: expiresAtMs, nowMs: nowMs - 1,
      direct: { context: { localProfileId: profileId, ...job }, binding, authority: oldAuthority,
        pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32)]).toString('base64url') },
    }), true);
    assert.equal(await consentIndex.noteFriendsDirectRouteFromTransaction(tx, {
      localProfileId: profileId, digest: anchorDigest, binding, sendRevision: 1, receiveRevision: 1, expiresAtMs, observedAtMs: nowMs - 1,
    }), true);
  });
  const attempts = [];
  const peerRosterHead = id('e');
  let pairCurrent = true;
  let beforeHandoff = () => {};
  let reply = { state: 'pending' };
  const currentAuthority = { ...oldAuthority, peerRosterHead };
  const consent = { async authorizeAlternate(input, discover) {
    assert.equal(input.previousAuthority.peerRosterHead, oldAuthority.peerRosterHead);
    return {
      binding, authority: currentAuthority, expiresAtMs, alternateDeviceIds: [newDevice], requireCurrent: () => true,
      verifyPair: () => pairCurrent, withCurrent: work => work(),
      mailbox: { supportsAlternateConsent: true,
        supportsAlternateConsentRoster: false,
        async requestAlternateConsent(input, { withSend }) {
          assert.equal(discover, false);
          assert.equal(input.anchorDigest, anchorDigest);
          assert.equal(input.siblingDeviceId, newDevice);
          await beforeHandoff();
          await withSend(() => attempts.push(input.attemptId));
          if (attempts.length === 1) throw new Error('reply lost');
          return reply;
        },
      },
    };
  } };
  const input = { profileId, peerId, storage, requireCurrent: () => true,
    friendSinceMs: job.friendSinceMs, pairRevision: job.pairRevision, signal: new AbortController().signal };
  const create = () => alternate.createFriendsAlternateDeviceRequests({ consent, clock: () => nowMs });
  const service = create();
  const eligible = await service.list(input);
  assert.deepEqual(eligible.deviceIds, [newDevice]);
  assert.deepEqual(attempts, []);
  const selection = { ...eligible, deviceId: newDevice };
  await assert.rejects(service.request(input, selection), /reply lost/);
  await storage.close();
  storage = open('open');
  input.storage = storage;
  assert.equal(await create().request(input, selection), true);
  assert.match(attempts[0], /^[a-f0-9]{64}$/);
  assert.equal(attempts[0], attempts[1]);

  const ready = { state: 'ready', ...currentAuthority, peerProfileId: peerId, peerDeviceId: newDevice,
    challengeExpiresAtMs: nowMs + 1, routeExpiresAtMs: expiresAtMs };
  for (const invalid of [{ peerProfileId: profileId }, { routeExpiresAtMs: expiresAtMs + 1 }]) {
    reply = { ...ready, ...invalid };
    assert.equal(await service.request(input, selection), false);
  }
  reply = ready;
  assert.equal(await service.request(input, selection), true);
  assert.equal(await service.request({ ...input, anchorDigest: id('f') }, selection), false);
  beforeHandoff = () => storage.transaction(tx => tx.removeState(namespace, profileId + '.' + peerId));
  await assert.rejects(service.request(input, selection));
  assert.equal(attempts.length, 5);
  assert.equal(new Set(attempts).size, 1);

  pairCurrent = false;
  await assert.rejects(service.request(input, selection));
  assert.equal(attempts.length, 5);
  pairCurrent = true;
  await storage.transaction(tx => consentIndex.queueFriendsConsentRevocationsFromTransaction(tx, {
    localProfileId: profileId, peerProfileId: peerId, nowMs,
  }));
  assert.equal(await service.request(input, selection), false);
  assert.equal(await service.list(input), null);
  assert.equal(attempts.length, 5);
}

test('alternate requests preserve their exact attempt after a lost reply and recheck the archived pair', t => verifyRequestRecovery(t));
test('native SQLCipher reopens the exact alternate invitation attempt', { skip: !nativePath },
  t => verifyRequestRecovery(t, createRequire(import.meta.url)(nativePath)));
