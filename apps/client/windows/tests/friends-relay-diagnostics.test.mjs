import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import diagnostics from '../electron/friends-relay-diagnostics.cjs';
import standbyText from '../electron/friends-relay-standby-text.cjs';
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
const singletonRoster = { authority: { grantId: 'fixture', grantRevision: 1,
  localRosterHead: id('9'), peerRosterHead: id('8') }, deviceIds: [id('7')] };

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
    roundTripMs: null, pendingTexts: 0, preparedPackets: 0,
    newTextReadiness: { primary: 'unverified', standby: 'unconfirmed', pairMatch: 'unconfirmed', existing: 'clear' } };
  assert.deepEqual(await inspect(setup.input), empty);
  assert.equal((await setup.select()).status, 'selected');
  await setup.stagePending();
  assert.deepEqual(await inspect(setup.input), { ...empty, currentRoute: route.origin,
    availability: 'unverified', pendingTexts: 1, issue: 'consent-missing',
    newTextReadiness: { ...empty.newTextReadiness, existing: 'prepared' } });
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
  const consent = { async withTextRoster(_input, work) { return work(singletonRoster); }, async authorize(input) {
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
    roundTripMs: 37, pendingTexts: 0, preparedPackets: 0,
    newTextReadiness: { primary: 'verified', standby: 'unconfirmed', pairMatch: 'unconfirmed', existing: 'clear' } };
  const blockedElapsed = elapsed;
  assert.equal(await inspect({ ...setup.input, expectedRoute: { ...route, tlsFingerprint: id('0') } }), null);
  assert.equal(elapsed, blockedElapsed, 'a different pin on the same origin must not call transport authorization');
  const exactInput = { ...setup.input, expectedRoute: { ...route } };
  const authenticated = [];
  assert.deepEqual(await inspect({ ...exactInput, onAuthenticatedPrimary: proof => authenticated.push(proof) }), online);
  assert.equal(authenticated.length, 1);
  assert.equal(authenticated[0].route.generationId, route.generationId);
  assert.equal(authenticated[0].binding, binding);
  currentReply = { active: false };
  assert.deepEqual(await inspect({ ...setup.input, onAuthenticatedPrimary: proof => authenticated.push(proof) }), { ...online, issue: 'route-inactive',
    newTextReadiness: { ...online.newTextReadiness, primary: 'unverified' } });
  assert.equal(authenticated.length, 1, 'inactive route is not an authenticated success for return');
  denied = true;
  assert.deepEqual(await inspect({ ...setup.input, onAuthenticatedPrimary: proof => authenticated.push(proof) }), { ...online, availability: 'unavailable', roundTripMs: null, issue: 'relay-denied',
    newTextReadiness: { ...online.newTextReadiness, primary: 'unverified' } });
  assert.equal(authenticated.length, 1);
  localAuthorityGone = true;
  assert.equal(await inspect(setup.input), null);
  localAuthorityGone = false;
  denied = false;
  invalidateSelection = true;
  assert.equal(await inspect(exactInput), null);
});

test('a denied expired mailbox gets one fresh authenticated lookup without treating denial as primary success', async () => {
  const setup = await fixture();
  await setup.select();
  const binding = await setup.recordConsent();
  let handshakes = 0;
  let closed = 0;
  const authenticated = [];
  const inspect = diagnostics.createFriendsRelayDiagnostics({ ...setup.options,
    consent: { async withTextRoster(_input, work) { return work(singletonRoster); }, async authorize(input) {
      assert.equal(input.binding, binding);
      if (input.localOnly) return { binding, requireCurrent: input.requireCurrent, withCurrent: work => work() };
      const session = ++handshakes;
      return { binding, requireCurrent: input.requireCurrent, withCurrent: work => work(), mailbox: {
        close() { closed++; },
        async lookupDirectConsent(_request, guard) {
          await guard.withSend(() => {});
          if (session === 1) throw Object.assign(new Error('session expired'), { code: 'DM_RELAY_MAILBOX_DENIED' });
          return { active: true, sendRevision: 1, receiveRevision: 1 };
        },
      } };
    } } });
  const result = await inspect({ ...setup.input, onAuthenticatedPrimary: proof => authenticated.push(proof) });
  assert.equal(result?.availability, 'reachable');
  assert.equal(result?.newTextReadiness.primary, 'verified');
  assert.equal(handshakes, 2);
  assert.equal(closed, 1);
  assert.equal(authenticated.length, 1, 'only the fresh active lookup proves primary recovery');
});

test('a denied mailbox cannot prove recovery after route or grant revocation or a second denial', async () => {
  for (const cause of ['revoked-route', 'revoked-grant', 'second-denial']) {
    const setup = await fixture();
    await setup.select();
    const binding = await setup.recordConsent();
    let remoteAuthorizations = 0;
    let closed = 0;
    const authenticated = [];
    const inspect = diagnostics.createFriendsRelayDiagnostics({ ...setup.options,
      consent: { async authorize(input) {
        assert.equal(input.binding, binding);
        if (input.localOnly) return cause === 'revoked-grant' ? null :
          { binding, requireCurrent: input.requireCurrent, withCurrent: work => work() };
        remoteAuthorizations++;
        if (remoteAuthorizations > 1 && cause === 'revoked-grant') return null;
        return { binding, requireCurrent: input.requireCurrent, withCurrent: work => work(), mailbox: {
          close() { closed++; },
          async lookupDirectConsent(_request, guard) {
            await guard.withSend(() => {});
            if (cause === 'revoked-route') await setup.deselect();
            throw Object.assign(new Error('session rejected'), { code: 'DM_RELAY_MAILBOX_DENIED' });
          },
        } };
      } } });
    const result = await inspect({ ...setup.input, onAuthenticatedPrimary: proof => authenticated.push(proof) });
    assert.equal(cause === 'second-denial' ? result?.issue : result, cause === 'second-denial' ? 'relay-denied' : null);
    assert.equal(remoteAuthorizations, cause === 'revoked-route' ? 1 : 2);
    assert.equal(closed, cause === 'revoked-route' ? 0 : 1);
    assert.equal(authenticated.length, 0);
  }
});

test('only an actual pre-prepare timeout is classified for automatic route eligibility', async () => {
  const setup = await fixture();
  await setup.select();
  const binding = await setup.recordConsent();
  let securityFailure = false;
  let delayedSecurityFailure = false;
  const inspect = diagnostics.createFriendsRelayDiagnostics({ ...setup.options, probeTimeoutMs: 5,
    consent: { async authorize(input) {
      assert.equal(input.binding, binding);
      if (input.localOnly) return { binding, requireCurrent: () => true, withCurrent: work => work() };
      if (securityFailure) throw Object.assign(new Error('bad certificate'), { code: 'DM_RELAY_TLS_PIN_MISMATCH' });
      return { binding, requireCurrent: () => !input.signal.aborted, withCurrent: work => work(),
        mailbox: { async lookupDirectConsent(_request, options) {
          await options.withSend(() => {});
          await new Promise(resolve => input.signal.addEventListener('abort', resolve, { once: true }));
          if (delayedSecurityFailure) throw Object.assign(new Error('bad certificate after deadline'), { code: 'DM_RELAY_TLS_PIN_MISMATCH' });
          throw Object.assign(new Error('request timed out'), { code: 'DM_RELAY_MAILBOX_CLOSED', operationTimedOut: true });
        } } };
    } } });
  const timeout = await inspect(setup.input);
  assert.equal(timeout?.availability, 'unavailable');
  assert.equal(timeout?.technicalTimeout, true);
  securityFailure = true;
  const denied = await inspect(setup.input);
  assert.equal(denied?.issue, 'relay-unavailable');
  assert.equal(denied?.technicalTimeout, undefined, 'TLS and authorization failures must not trigger automatic fallback');
  securityFailure = false;
  delayedSecurityFailure = true;
  const delayed = await inspect(setup.input);
  assert.equal(delayed?.technicalTimeout, undefined, 'a security failure reported after the deadline is still a security failure');
});

test('one primary device probe cannot prove the complete text audience matches standby', async () => {
  const setup = await fixture();
  await setup.select();
  const binding = await setup.recordConsent();
  const backup = { ...route, origin: 'https://backup.pawtalk.net', relayId: id('a'), generationId: id('b') };
  let standbyDeviceId = id('7');
  let fullRosterChecks = 0;
  let rosterDeviceIds = [id('7'), id('8')];
  const authenticated = [];
  const observed = { ...setup.input, onAuthenticatedPrimary: proof => authenticated.push(proof) };
  const inspect = diagnostics.createFriendsRelayDiagnostics({ ...setup.options,
    consent: { async withTextRoster(_input, work) {
      fullRosterChecks++;
      return work({ authority: { grantId: 'fixture', grantRevision: 1, localRosterHead: id('9'), peerRosterHead: id('8') },
        deviceIds: rosterDeviceIds });
    }, async authorize(input) {
      assert.equal(input.binding, binding);
      return { binding, requireCurrent: () => true, withCurrent: work => work(), mailbox: {
        async lookupDirectConsent(_request, guard) {
          await guard.withSend(() => {});
          return { active: true, sendRevision: 1, receiveRevision: 1 };
        },
      } };
    } },
    async listStandbyTarget(input, verifyPrimary) {
      return await input.storage.transaction(verifyPrimary)
        ? { route: backup, expiresAtMs: now + 100, localDeviceId: deviceId, deviceId: standbyDeviceId, digest } : null;
    },
    elapsedTime: (() => { let time = 0; return () => time += 1; })(),
  });
  assert.deepEqual((await inspect(observed)).newTextReadiness,
    { primary: 'unverified', standby: 'locally-authorized', pairMatch: 'unconfirmed', existing: 'clear' });
  // Neither matching nor differing from the probed device proves the full audience.
  standbyDeviceId = id('8');
  assert.deepEqual((await inspect(observed)).newTextReadiness,
    { primary: 'unverified', standby: 'locally-authorized', pairMatch: 'unconfirmed', existing: 'clear' });
  assert.equal(authenticated.length, 0, 'a one-device probe cannot trigger full-audience return');
  rosterDeviceIds = [id('7')];
  standbyDeviceId = id('7');
  assert.deepEqual((await inspect(observed)).newTextReadiness,
    { primary: 'verified', standby: 'locally-authorized', pairMatch: 'same-device', existing: 'clear' });
  standbyDeviceId = id('8');
  assert.deepEqual((await inspect(observed)).newTextReadiness,
    { primary: 'verified', standby: 'locally-authorized', pairMatch: 'different-device', existing: 'clear' });
  assert.equal(fullRosterChecks, 4, 'each primary observation used the current signed roster');
  assert.equal(authenticated.length, 2, 'only singleton observations can trigger return');
});

test('Relay diagnostics show only the locally authorized standby text route for the current friend', async () => {
  const setup = await fixture();
  await setup.select();
  const backup = { ...route, origin: 'https://backup.pawtalk.net', relayId: id('a'), generationId: id('b') };
  const approved = { route: backup, expiresAtMs: now + 100, localDeviceId: deviceId, deviceId: id('7'), digest };
  let offered = approved;
  let lookups = 0;
  let duringLookup;
  const inspect = diagnostics.createFriendsRelayDiagnostics({ ...setup.options,
    async listStandbyTarget(input, verifyPrimary) {
      lookups++;
      assert.deepEqual({ ...input, requireCurrent: setup.input.requireCurrent }, setup.input);
      assert.equal(input.requireCurrent(), true);
      if (duringLookup) await duringLookup();
      return await input.storage.transaction(verifyPrimary) ? offered : null;
    } });
  const ready = await inspect(setup.input);
  assert.equal(ready.currentRoute, route.origin);
  assert.equal(ready.backupRoute, backup.origin);
  assert.deepEqual(ready.newTextReadiness, { primary: 'unverified', standby: 'locally-authorized',
    pairMatch: 'unconfirmed', existing: 'clear' });
  assert.equal(ready.availability, 'unverified');
  assert.equal(ready.roundTripMs, null);
  assert.equal(await inspect({ ...setup.input, expectedRoute: route }), null);
  assert.equal(lookups, 1, 'pinned primary route probes do not inspect the standby');
  for (const invalid of [null, { ...approved, expiresAtMs: now }, { ...approved, localDeviceId: id('0') },
    { ...approved, route: { ...backup, origin: route.origin } }, { ...approved, route: { ...backup, tlsFingerprint: 'bad' } }]) {
    offered = invalid;
    assert.equal((await inspect(setup.input)).backupRoute, null);
  }
  duringLookup = async () => { throw new Error('standby read failed'); };
  assert.equal((await inspect(setup.input)).backupRoute, null);
  offered = approved;
  duringLookup = setup.stagePending;
  assert.equal(await inspect(setup.input), null, 'a newly prepared packet invalidates the combined readiness snapshot');
  duringLookup = setup.deselect;
  assert.equal(await inspect(setup.input), null, 'the old route cannot be reported after a concurrent selection change');
});

test('new-text readiness retains an ambiguous intent fence without moving the primary selection', async () => {
  const setup = await fixture();
  await setup.select();
  const backup = { ...route, origin: 'https://backup.pawtalk.net', relayId: id('a'), generationId: id('b') };
  const inspect = diagnostics.createFriendsRelayDiagnostics({ ...setup.options,
    async listStandbyTarget(input, verifyPrimary) {
      assert.equal(await input.storage.transaction(verifyPrimary), true);
      return { route: backup, expiresAtMs: now + 100, localDeviceId: deviceId, deviceId: id('7'), digest };
    } });
  let observed = 0;
  const snapshot = await inspect({ ...setup.input, async readAmbiguousIntent(tx) {
    observed++;
    assert.equal(typeof tx.getState, 'function');
    return true;
  } });
  assert.equal(observed, 2, 'the intent is rechecked with the standby authority before projection');
  assert.deepEqual(snapshot.newTextReadiness, {
    primary: 'unverified', standby: 'locally-authorized', pairMatch: 'unconfirmed', existing: 'ambiguous',
  });
  assert.equal((await setup.input.storage.transaction(tx => choices.readFriendsRelaySelectionFromTransaction(tx, {
    localProfileId: profileId, localDeviceId: deviceId, peerProfileId: setup.input.peerId,
  }))).route.origin, route.origin);
  await setup.deselect();
  assert.equal((await inspect(setup.input)).backupRoute, null);
});

test('primary evidence and signed standby are verified in the same local transaction', async () => {
  const setup = await fixture();
  const { profileId, peerId, friendSinceMs, pairRevision, signal } = setup.input;
  const backup = { ...route, origin: 'https://backup.pawtalk.net' };
  let active = true;
  let observedPrimary;
  const lease = {
    route: backup, expiresAtMs: now + 100, routeBinding: { digest }, signal,
    requireCurrent: () => true, withCurrent: work => work(),
    carrier: { context: { localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId,
      peerDeviceId: id('7'), friendSinceMs, pairRevision }, peerDevice: { deviceId: id('7') }, peerDeviceCount: 1 },
    async verify(tx) {
      if (observedPrimary) assert.equal(tx, observedPrimary, 'standby must use the exact primary transaction');
      return active;
    },
  };
  const provider = standbyText.createFriendsRelayStandbyText({ candidateConsent: {
    async listAnchors() { return [{ peerId, peerDeviceId: id('7'), digest, route: backup }]; },
    async withActiveScope(_input, work, eligible) {
      return eligible({}, { peerDeviceCount: lease.carrier.peerDeviceCount }) ? work(lease) : null;
    },
    withActiveMailbox() { assert.fail('receiver diagnostics must not dial the standby'); },
  }, devices: setup.options.devices, supportsPeer: () => true,
  async prepareCapability(scope) {
    assert.equal(scope.localOnly, true);
    return { expiresAtMs: now + 100, async verify(tx) { assert.equal(tx, observedPrimary); return true; } };
  }, clock: () => now });
  const target = await provider.listSendTarget(setup.input, async tx => {
    observedPrimary = tx;
    return true;
  });
  assert.equal(target.route.origin, backup.origin);
  lease.carrier.peerDeviceCount = 2;
  assert.equal(await provider.listSendTarget(setup.input, async tx => {
    observedPrimary = tx;
    return true;
  }), null, 'one exact-device standby authorization does not cover a multi-device audience');
  lease.carrier.peerDeviceCount = 1;
  assert.equal(await provider.listSendTarget(setup.input, async tx => {
    observedPrimary = tx;
    active = false;
    return true;
  }), null, 'the primary check cannot admit a retired standby');
});
