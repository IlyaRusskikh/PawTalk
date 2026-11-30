import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import diagnostics from '../electron/friends-relay-diagnostics.cjs';
import pairs from '../electron/friends-pair-store.cjs';
import roots from '../electron/friends-root-public.cjs';
import choices from '../electron/friends-relay-selections.cjs';
import revocations from '../electron/friends-consent-revocations.cjs';
import pending from '../electron/friends-pending-text.cjs';

const id = digit => digit.repeat(64);
const profileId = id('1');
const deviceId = id('2');
const now = 1_800_000_000_000;
const friendSinceMs = now - 100;
const route = { origin: 'https://relay.pawtalk.net', relayId: id('3'), generationId: id('4'), tlsFingerprint: id('5') };
const digest = id('6');

async function fixture() {
  const state = new Map();
  const storage = { async transaction(work) {
    return work({
      readInboxActivityHead: () => 0,
      getState(namespace, key) {
        const raw = state.get(namespace + ':' + key);
        return raw ? Buffer.from(raw) : null;
      },
      putState(namespace, key, bytes) { state.set(namespace + ':' + key, Buffer.from(bytes)); },
      insertState(namespace, key, bytes) {
        const scoped = namespace + ':' + key;
        assert(!state.has(scoped));
        state.set(scoped, Buffer.from(bytes));
      },
      removeState(namespace, key) { state.delete(namespace + ':' + key); },
    });
  } };
  const peerRoot = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
  const peerId = roots.friendsProfileIdForRoot(peerRoot);
  const pairStore = new pairs.FriendsPairStore({ storage, localProfileId: profileId });
  const requestId = id('d');
  await pairStore.compareAndSetPair(profileId, peerId, null, {
    peerRoot, peerTrust: 'tofu',
    pair: { localProfileId: profileId, peerProfileId: peerId, blocked: false, friendSinceMs, changedAtMs: friendSinceMs,
      revision: 1, closedThroughMs: 0, requests: [{ requestId, requestDigest: id('e'), senderProfileId: profileId,
        recipientProfileId: peerId, issuedAtMs: friendSinceMs - 1, expiresAtMs: now + 1000, status: 'accepted' }] },
  });
  const selection = new choices.FriendsRelaySelections({ storage, localProfileId: profileId, clock: () => now });
  const scope = { localDeviceId: deviceId, peerProfileId: peerId, requireCurrent: () => true };
  const select = () => selection.select({ ...scope, route, expectedRevision: 0 });
  const deselect = () => selection.revoke({ ...scope, expectedRevision: 1 });

  async function stagePending() {
    const base = { localDeviceId: deviceId, peerProfileId: peerId, peerRosterHead: id('8'), localRosterHead: id('9'),
      route, selectionRevision: 1, grantId: 'fixture', grantRevision: 1, pairRevision: 1, friendSinceMs,
      createdAtMs: now - 50, expiresAtMs: now + 1000, text: 'test draft' };
    await storage.transaction(async tx => {
      for (const [messageId, expiresAtMs] of [[id('a'), base.expiresAtMs], [id('b'), now]]) {
        const result = await pending.enqueuePendingFriendsTextFromTransaction(tx, { localProfileId: profileId, nowMs: now - 1,
          intent: { ...base, messageId, expiresAtMs } });
        assert.equal(result.status, 'queued');
      }
    });
  }

  async function recordConsent() {
    const job = { localDeviceId: deviceId, peerProfileId: peerId, peerDeviceId: id('7'), requestId,
      kind: 'sibling', route, selectionRevision: 1, pairRevision: 1, friendSinceMs, expiresAtMs: now + 6000 };
    const binding = revocations.siblingConsentBinding({ ...job, localProfileId: profileId }, 'initiator');
    await storage.transaction(async tx => {
      assert.equal(await revocations.trackFriendsConsentFromTransaction(tx, {
        localProfileId: profileId, job, digest, routeExpiresAtMs: job.expiresAtMs, nowMs: now,
        direct: { context: { ...job, localProfileId: profileId }, binding, bootstrapRole: 'initiator',
          pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32)]).toString('base64url'),
          authority: { grantId: 'fixture', grantRevision: 1, peerRosterHead: id('8'), localRosterHead: id('9') } },
      }), true);
      assert.equal(await revocations.noteFriendsDirectRouteFromTransaction(tx, { localProfileId: profileId, digest, binding,
        sendRevision: 1, receiveRevision: 1, expiresAtMs: job.expiresAtMs, observedAtMs: now }), true);
    });
    return binding;
  }

  const controller = new AbortController();
  const input = { storage, profileId, peerId, friendSinceMs, pairRevision: 1, signal: controller.signal, requireCurrent: () => true };
  return { input, select, deselect, stagePending, recordConsent, controller,
    options: { devices: { async get() { return { profileId, deviceId }; } }, clock: () => now } };
}

test('Relay diagnostics report local selection and exact live text count before any wire operation is possible', async () => {
  const setup = await fixture();
  const inspect = diagnostics.createFriendsRelayDiagnostics({ ...setup.options,
    consent: { authorize() { assert.fail('there is no current consent to probe'); } } });
  const empty = { status: 'ready', currentRoute: null, backupRoute: null, availability: 'not-configured',
    roundTripMs: null, pendingTexts: 0, preparedPackets: 0 };
  assert.deepEqual(await inspect(setup.input), empty);
  assert.equal((await setup.select()).status, 'selected');
  await setup.stagePending();
  assert.deepEqual(await inspect(setup.input), { ...empty, currentRoute: route.origin,
    availability: 'unverified', pendingTexts: 1, issue: 'consent-missing' });
});

test('Relay diagnostics time only the guarded lookup and withhold a result after selection changes', async () => {
  const setup = await fixture();
  await setup.select();
  const binding = await setup.recordConsent();
  let currentReply = { active: true, sendRevision: 1, receiveRevision: 1 };
  let elapsed = 100;
  let invalidateSelection = false;
  let denied = false;
  let localAuthorityGone = false;
  const consent = { async authorize(input) {
    assert.equal(input.operation, 'lookup');
    assert.equal(input.binding, binding);
    assert.equal(input.requireCurrent(), true);
    if (input.localOnly && localAuthorityGone) return null;
    elapsed += 20;
    return { binding, requireCurrent: input.requireCurrent, withCurrent: work => work(), mailbox: {
      async lookupDirectConsent(request, guard) {
        assert.deepEqual(request, { digest });
        await guard.withSend(() => { elapsed += 37; });
        if (invalidateSelection) await setup.deselect();
        if (denied) throw Object.assign(new Error('private credential detail'), { code: 'DM_RELAY_MAILBOX_DENIED' });
        return currentReply;
      },
    } };
  } };
  const inspect = diagnostics.createFriendsRelayDiagnostics({ ...setup.options, consent, elapsedTime: () => elapsed });
  const online = { status: 'ready', currentRoute: route.origin, backupRoute: null, availability: 'reachable',
    roundTripMs: 37, pendingTexts: 0, preparedPackets: 0 };
  const blockedElapsed = elapsed;
  assert.equal(await inspect({ ...setup.input, expectedRoute: { ...route, tlsFingerprint: id('0') } }), null);
  assert.equal(elapsed, blockedElapsed, 'a different pin on the same origin must not call transport authorization');
  const exactInput = { ...setup.input, expectedRoute: { ...route } };
  assert.deepEqual(await inspect(exactInput), online);
  currentReply = { active: false };
  assert.deepEqual(await inspect(setup.input), { ...online, issue: 'route-inactive' });
  denied = true;
  assert.deepEqual(await inspect(setup.input), { ...online, availability: 'unavailable', roundTripMs: null, issue: 'relay-denied' });
  localAuthorityGone = true;
  assert.equal(await inspect(setup.input), null);
  localAuthorityGone = false;
  denied = false;
  invalidateSelection = true;
  assert.equal(await inspect(exactInput), null);
});
