import assert from 'node:assert/strict';
import test from 'node:test';
import directModule from '../electron/friends-native-direct-messaging.cjs';
import revocations from '../electron/friends-consent-revocations.cjs';

const id = digit => digit.repeat(64);
const { acceptedConsentBinding, trackFriendsConsentFromTransaction,
  noteFriendsDirectRouteFromTransaction } = revocations;

test('real direct roster provider keeps two exact targets and local action head distinct', async t => {
  const profileId = id('a'), peerId = id('b'), localDeviceId = id('c');
  const devices = [id('d'), id('e')];
  const localRosterHead = id('1'), peerRosterHead = id('2');
  const route = { relayId: id('4'), generationId: id('5'),
    origin: 'https://relay.pawtalk.net', tlsFingerprint: id('3') };
  const nowMs = 100_000, deadline = nowMs + 4_000;
  const authority = { grantId: 'test-grant', grantRevision: 1,
    localRosterHead, peerRosterHead };
  const records = new Map();
  const tx = {
    readInboxActivityHead() {},
    getState(namespace, key) { const value = records.get(namespace + key); return value ? Buffer.from(value) : null; },
    putState(namespace, key, value) { records.set(namespace + key, Buffer.from(value)); },
    removeState(namespace, key) { records.delete(namespace + key); },
    insertState(namespace, key, value) { assert.ok(!records.has(namespace + key)); this.putState(namespace, key, value); },
  };
  const storage = { transaction: work => work(tx) };
  const lifetime = new AbortController();
  t.after(() => lifetime.abort());
  const roster = { profileId, peerId, localDeviceId, route, authority,
    rosterHead: peerRosterHead, deviceIds: devices, pairRevision: 1,
    friendSinceMs: nowMs - 100, selectionRevision: 1,
    expiresAtMs: deadline, requireCurrent: () => !lifetime.signal.aborted && nowMs < roster.expiresAtMs,
    verifyPair: async () => true };
  const direct = directModule.createNativeFriendsDirectMessaging({
    api: { PublicKey: { deserialize() {} }, CiphertextMessageType: { Whisper: 2 } },
    devices: { get: () => ({ profileId, deviceId: localDeviceId }) },
    consent: { authorize: () => null,
      resolveTextRoster: async () => roster,
      withTextRoster: async (_input, work) => work(roster) },
    sharedCommunity: { supportsPeer: permission =>
      permission?.route?.relayId === route.relayId && devices.includes(permission.peerDeviceId) },
    textTTL: 5_000, clock: () => nowMs, requireCompleteTextRoster: true,
  });
  for (const [index, peerDeviceId] of devices.entries()) {
    const requestId = id(String(index + 6));
    const job = { peerProfileId: peerId, localDeviceId, peerDeviceId, requestId,
      requestDigest: id('8'), acceptanceDigest: id('9'), returnBinding: id('a'),
      pairRevision: 1, friendSinceMs: roster.friendSinceMs,
      expiresAtMs: deadline, direction: 'outgoing', route, selectionRevision: 1 };
    const binding = acceptedConsentBinding(profileId, job);
    assert.ok(await trackFriendsConsentFromTransaction(tx, { localProfileId: profileId,
      job, digest: id(String(index + 8)), routeExpiresAtMs: deadline, nowMs,
      direct: { context: { localProfileId: profileId, ...job }, binding,
        pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32, index + 1)]).toString('base64url'), authority } }));
    assert.ok(await noteFriendsDirectRouteFromTransaction(tx, { localProfileId: profileId,
      digest: id(String(index + 8)), binding, sendRevision: 1, receiveRevision: 1,
      observedAtMs: nowMs, expiresAtMs: deadline,
      messageDeadlineMs: deadline - 1, attachmentDeadlineMs: 0 }));
    await direct.acceptedConsent.onActiveSnapshot({ snapshot: { digest: id(String(index + 8)),
      context: { localProfileId: profileId, ...job }, binding },
      storage, leaseSignal: lifetime.signal, requireCurrent: () => true });
  }
  const input = { storage, profileId, peerId, expectedPairRevision: 1,
    friendSinceMs: roster.friendSinceMs, signal: lifetime.signal, requireCurrent: () => true };
  const result = await direct.sharedCommunityRoutes.withRecipients(input, async scope => {
    assert.equal(await storage.transaction(tx => scope.verifyTargets(tx)), true);
    return { localHead: scope.localRosterHead, peerHead: scope.rosterHead,
      targets: scope.targets.map(target => [target.peerDeviceId, target.expiresAtMs]) };
  });
  assert.deepEqual(result, { localHead: localRosterHead, peerHead: peerRosterHead,
    targets: devices.map(device => [device, deadline - 1]) });
  roster.deviceIds = [devices[0], id('f')];
  assert.equal(await direct.sharedCommunityRoutes.withRecipients(input, () => assert.fail('partial cohort accepted')), null);
  roster.deviceIds = devices;
  roster.authority = { ...authority, localRosterHead: id('f') };
  assert.equal(await direct.sharedCommunityRoutes.withRecipients(input, () => assert.fail('wrong local head accepted')), null);
  roster.authority = authority;
  roster.expiresAtMs = nowMs;
  assert.equal(await direct.sharedCommunityRoutes.withRecipients(input, () => assert.fail('expired roster accepted')), null);
});
