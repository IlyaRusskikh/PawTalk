'use strict';

const assert = require('node:assert/strict');
const { createHash, randomBytes, sign } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { rm } = require('node:fs/promises');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { app } = require('electron');
const { initializeParty, identity, directory } = require('./dm-own-device-sync-native.cjs');
const { fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');
const { exchangeFixturePreKeys } = require('./dm-friends-fanout-relay-native.cjs');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
const { createDMSignalBinding } = require('../electron/dm-signal-binding.cjs');
const { friendsProfileIdForRoot } = require('../electron/friends-root-public.cjs');
const { probeTemporaryRoomEnrollment } = require('../electron/friends-relay-capabilities.cjs');
const { createLocalRelayEnrollmentAdmissions } = require('../electron/friends-local-relay-admissions.cjs');
const { acquireTemporaryRoomRoute } = require('../electron/friends-local-relay-route.cjs');
const { createFriendsOwnDeviceRelayRuntime } = require('../electron/friends-own-device-relay-runtime.cjs');
const { beginTemporaryOwnDeviceChoice, settleTemporaryOwnDeviceChoice, readTemporaryOwnDeviceSelection,
  acquireTemporaryOwnDeviceApproval } = require('../electron/friends-temporary-own-device-choice.cjs');
const { readOwnDeviceRelayChoice, retainOwnDeviceRelayChoice } = require('../electron/friends-own-device-relay-choice.cjs');
const { acquireNativeTemporaryOwnDeviceRelay } = require('../electron/friends-native-temporary-own-device-relay.cjs');
const { openOwnDeviceRelayMailbox } = require('../electron/dm-own-device-relay-mailbox.cjs');
const { createDMOwnDeviceSync } = require('../electron/dm-own-device-sync.cjs');
const { preparePrivateFriendRequest, preparePrivateFriendResolution, verifyPrivateFriendRequest } = require('../electron/friends-request-proof.cjs');
const { acceptedFriendsEpisode } = require('../electron/friends-accepted-episode.cjs');
const { saveFriendsRelationshipRequestFromTransaction, saveFriendsRelationshipAcceptanceFromTransaction,
  installVerifiedTemporarySiblingRelationship, withCurrentStagedFriendsRelationship,
  clearFriendsRelationshipProofFromTransaction } = require('../electron/friends-relationship-proof.cjs');
const { recordLocalFriendsClosureFromTransaction } = require('../electron/friends-relationship-closure.cjs');
const { applyFriendshipEvent } = require('../../../../shared/dm-friendship.mjs');
const { saveFirstContactReturnFromTransaction, readFirstContactReturnFromTransaction } = require('../electron/friends-first-contact-return.cjs');
const { stageTemporaryAcceptedConsentFromTransaction, listTemporaryConsentsFromTransaction,
  saveTemporaryConsentFromTransaction } = require('../electron/friends-temporary-consent.cjs');
const { createNativeTemporaryDirectRoute } = require('../electron/friends-native-temporary-direct-route.cjs');
const { createNativeTemporarySiblingConsent, readNativeTemporarySiblingConsent } = require('../electron/friends-native-temporary-sibling-consent.cjs');
const { createNativeTemporarySiblingReactivation } = require('../electron/friends-native-temporary-sibling-reactivation.cjs');
const { registerTemporarySiblingRenewalIPC } = require('../electron/friends-temporary-sibling-renewal-ipc.cjs');
const { readTemporarySiblingApproval } = require('../electron/friends-temporary-sibling-reactivation.cjs');
const { createNativeTemporaryFriendsConsent } = require('../electron/friends-native-temporary-consent.cjs');
const { processTemporaryFriendsConsents } = require('../electron/friends-temporary-consent-worker.cjs');
const { createTemporarySiblingRevoker } = require('../electron/friends-temporary-sibling-revocation.cjs');
const { listRetiredTemporarySiblingRoutesFromTransaction,
  readTemporarySiblingReactivationRouteFromTransaction } = require('../electron/friends-temporary-sibling-route-store.cjs');
const { createTemporarySiblingReceiptReconciler } = require('../electron/friends-temporary-sibling-receipt.cjs');
const { createTemporarySiblingDispatcher } = require('../electron/friends-temporary-sibling-dispatch.cjs');
const { createNativeTemporarySiblingSignalBootstrap, publishTemporarySiblingSignalPreKey,
  temporarySiblingSignalState } = require('../electron/friends-temporary-sibling-signal.cjs');
const { createNativeFriendsDirectOutbox } = require('../electron/friends-native-direct-outbox.cjs');
const { createTemporaryFriendsDirectInbox } = require('../electron/friends-temporary-direct-inbox.cjs');
const { bindTemporaryFriendsDelivery } = require('../electron/friends-temporary-direct-delivery.cjs');
const { listPendingFriendsTextFromTransaction } = require('../electron/friends-pending-text.cjs');
const { listStagedOutgoingDMText, readOutgoingDMTextEvidenceFromTransaction,
  readStagedOutgoingDMTextFromTransaction } = require('../electron/dm-outgoing-text.cjs');
const { processRelayOutboxPage } = require('../electron/dm-relay-delivery.cjs');

const clock = Date.now;
const recoverReceipt = process.env.PAWTALK_QUALIFY_TEMPORARY_SIBLING_RECEIPT_RECOVERY === '1';
const id = () => randomBytes(32).toString('hex');
const signProof = (key, prepared) => ({ ...prepared.proof, signature: sign(null, prepared.frame, key).toString('base64url') });

async function seedExistingContact(c, p1, input) {
  const anchor = input.directAnchorStatus;
  const issuedAtMs = clock() - 3000;
  const at = issuedAtMs + 1000;
  const request = signProof(c.root.privateKey, preparePrivateFriendRequest({ requestId: id(), senderProfileId: c.local.profileId,
    senderRoot: c.root.deviceKey, recipientProfileId: p1.local.profileId, issuedAtMs, expiresAtMs: anchor.expiresAtMs }));
  const verified = await verifyPrivateFriendRequest({ proof: request, expectedSenderProfileId: c.local.profileId,
    expectedRecipientProfileId: p1.local.profileId, pinnedSenderRoot: c.root.deviceKey, nowMs: issuedAtMs });
  assert.equal(verified.status, 'verified');
  const row = { ...verified.request, expiresAtMs: request.expiresAtMs, status: 'accepted' };
  const acceptance = signProof(p1.root.privateKey, preparePrivateFriendResolution({ request: row, kind: 'accept',
    actorProfileId: p1.local.profileId, actorRoot: p1.root.deviceKey, issuedAtMs: at }));
  let episode;
  for (const [party, other] of [[c, p1], [p1, c]]) {
    const { storage, local: { profileId, deviceId }, room, rosterHead } = party;
    const peerProfileId = other.local.profileId;
    const pair = { localProfileId: profileId, peerProfileId, blocked: false, closedThroughMs: 0, revision: 1,
      changedAtMs: at, friendSinceMs: at, requests: [row] };
    episode ??= acceptedFriendsEpisode(pair, profileId, peerProfileId);
    assert.equal(acceptedFriendsEpisode(pair, profileId, peerProfileId), episode);
    assert.equal((await party.rosters.observe({ localProfileId: profileId, pinnedRoot: other.root.deviceKey,
      proof: other.manifest.roster, nowMs: clock() })).decision, 'accepted');
    const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
    await storage.transaction(async tx => {
      assert.equal(await pairs.compareAndSetPairFromTransaction(tx, profileId, peerProfileId, null,
        { peerRoot: other.root.deviceKey, peerTrust: 'tofu', pair }), true);
      const scope = { localProfileId: profileId, peerProfileId, pair, nowMs: clock() };
      assert.equal(await saveFriendsRelationshipRequestFromTransaction(tx, { ...scope, proof: request }), true);
      assert.equal(await saveFriendsRelationshipAcceptanceFromTransaction(tx, { ...scope, proof: acceptance }), true);
      const locator = { direction: party === c ? 'outgoing' : 'incoming', localProfileId: profileId, localDeviceId: deviceId,
        peerProfileId, peerDeviceId: other.local.deviceId, requestId: row.requestId, requestDigest: row.requestDigest,
        expiresAtMs: row.expiresAtMs, peerRoot: other.root.deviceKey, peerSignalPublicKey: other.pin, temporaryRoom: room };
      assert.equal(await saveFirstContactReturnFromTransaction(tx, locator), true);
      const exact = await readFirstContactReturnFromTransaction(tx, locator, clock());
      assert.ok(exact);
      assert.equal(await stageTemporaryAcceptedConsentFromTransaction(tx, { locator: exact, proof: acceptance, pair,
        nowMs: clock(), expiresAtMs: row.expiresAtMs }), true);
      const [entry] = await listTemporaryConsentsFromTransaction(tx, { localProfileId: profileId, nowMs: clock() });
      const staged = await saveTemporaryConsentFromTransaction(tx, { localProfileId: profileId, entry, nowMs: clock(),
        offer: { digest: input.directAnchorDigest, challengeExpiresAtMs: at + 1000, routeExpiresAtMs: anchor.expiresAtMs } });
      assert.ok(staged);
      assert.ok(await saveTemporaryConsentFromTransaction(tx, { localProfileId: profileId, entry: staged, nowMs: clock(),
        rosterHeads: { localRosterHead: rosterHead, peerRosterHead: other.rosterHead }, active: {
          sendRevision: party === c ? anchor.sendRevision : anchor.receiveRevision,
          receiveRevision: party === c ? anchor.receiveRevision : anchor.sendRevision, expiresAtMs: anchor.expiresAtMs } }));
    });
  }
  return episode;
}

async function openParty(name, manifest, native, api) {
  const root = identity(manifest.rootSeed);
  const device = identity(manifest.deviceSeed);
  const profile = { profileId: friendsProfileIdForRoot(root.deviceKey), profileKey: root.deviceKey };
  assert.equal(manifest.profileId, profile.profileId);
  assert.equal(manifest.deviceId, device.deviceId);
  const party = await initializeParty({ name, native, api, profile, device, proof: manifest.roster, clock });
  assert.equal(party.rosterHead, manifest.rosterHead);
  return { ...party, name, profile, root, manifest, pin: party.proof.signalPublicKey };
}

async function exercise() {
  const input = JSON.parse(readFileSync(0, 'utf8'));
  const { reactivationOrder } = input;
  assert.ok(['', 'contact-first', 'sibling-first'].includes(reactivationOrder));
  const { origin, dialOrigin, certPem, tlsFingerprint, serverId, cutoverDigest, anchorDigest, relayId, generationId } = input;
  assert.equal(new URL(dialOrigin).hostname, '127.0.0.1');
  assert.equal(new URL(dialOrigin).protocol, 'https:');
  assert.match(new URL(origin).hostname, /^10\./);
  assert.ok(Number.isSafeInteger(input.nowMs));
  const signalPackage = path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE);
  assert.equal(JSON.parse(readFileSync(path.join(signalPackage, 'package.json'), 'utf8')).version, '0.108.7');
  const api = require(signalPackage);
  const native = require(path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE));
  const controller = new AbortController();
  const { signal } = controller;
  const requireCurrent = () => !signal.aborted;
  const community = Object.freeze({ serverId, origin, tlsFingerprint, cutoverDigest, anchorDigest });
  const membership = { findJoinedFriendsLocalRelayCommunity: async wanted => wanted === serverId && requireCurrent() ? community : null,
    withCurrentFriendsLocalRelayCommunity: (approved, work) => approved === community && requireCurrent() ? work() : null };
  const openTLS = fixtureTLS({ origin: dialOrigin, certPem }, origin, tlsFingerprint, { pinOnly: true });
  const rooms = [];
  const closers = [];
  const runtimes = [];
  try {
    const goRoom = await probeTemporaryRoomEnrollment({ origin, tlsFingerprint, signal, requireCurrent, openTLS });
    assert.deepEqual({ ...goRoom }, { origin, tlsFingerprint, relayId, generationId });
    for (const [name, manifest] of [['C', input.retained], ['P1', input.original], ['P2', input.sibling]]) {
      const party = await openParty(name, manifest, native, api);
      rooms.push(party);
      const { storage, local: { profileId, deviceId }, profile, devices, rosters, rosterHead } = party;
      const admissions = createLocalRelayEnrollmentAdmissions({ storage, profileId, deviceId,
        community, route: goRoom, clock, withCurrentCommunity: work => membership.withCurrentFriendsLocalRelayCommunity(community, work) });
      assert.deepEqual(await admissions.save({ result: { origin, fingerprint: tlsFingerprint, relayId, generationId, profileId, deviceId,
        grantId: manifest.grantId, expiresAtMs: manifest.expiresAtMs }, expectedRevision: 0, requireCurrent, signal }), { status: 'saved' });
      const terms = { api, identity: { get: () => profile }, devices, rosters, membership, clock, openTLS };
      const lease = await acquireTemporaryRoomRoute({ ...terms, serverId, profileId, deviceId, expectedRosterHead: rosterHead,
        storage, signal, requireCurrent });
      assert.ok(lease, name + ' independent room admission');
      party.room = Object.freeze({ serverId, authorityId: lease.authorityId, relayId, generationId });
      lease.release();
      party.terms = terms;
      party.direct = createNativeTemporaryDirectRoute(terms);
      party.sibling = createNativeTemporarySiblingConsent({ ...terms, temporaryDirect: party.direct });
    }
    const [c, p1, p2] = rooms;
    assert.equal(p1.local.profileId, p2.local.profileId);
    assert.equal(p1.rosterHead, p2.rosterHead);
    assert.equal(new Set(rooms.map(party => party.local.deviceId)).size, 3);
    const episodeId = await seedExistingContact(c, p1, input);
    await exchangeFixturePreKeys({ api, sender: c, recipient: p1, senderPin: c.pin, recipientPin: p1.pin, clock });
    console.log('PASS three independent approvals on one volatile Go room; only the original C-P1 chat is established in the baseline fixture');

    const scopeFor = party => ({ storage: party.storage, profileId: party.local.profileId, localDeviceId: party.local.deviceId,
      signal, requireCurrent });
    const choiceFor = party => ({ ...scopeFor(party), deviceId: party.local.deviceId, temporaryRoom: party.room,
      peerDeviceId: (party === p1 ? p2 : p1).local.deviceId });
    const approvalInfo = input.ownDeviceApproval;
    const closedNotifications = [];
    for (const party of [p1, p2]) {
      const scope = choiceFor(party);
      const pending = await beginTemporaryOwnDeviceChoice(scope, { expectedRevision: 0, digest: approvalInfo.digest, approval: approvalInfo });
      assert.equal(pending.status, 'waiting');
      const settled = await settleTemporaryOwnDeviceChoice(scope, { expectedRevision: pending.revision,
        result: { status: 'active', digest: approvalInfo.digest, approval: approvalInfo } });
      assert.equal(settled.status, 'active');
      const worker = createFriendsOwnDeviceRelayRuntime({ ...party.terms, withAccess: work => work(scopeFor(party)),
        mayRun: requireCurrent, policy: { packetTTL: 25_000, preKeyTTL: 30_000 }, temporaryOwnDevice: { membership, openTLS,
          onRelationshipClosed: (localProfileId, peerId) => closedNotifications.push([party.name, localProfileId, peerId]) } });
      runtimes.push({ worker, scope, revision: settled.revision });
      worker.wake();
    }
    const readyBy = clock() + 38_000;
    let states;
    do {
      states = runtimes.map(({ worker, scope, revision }) => worker.status({ ...scope, revision }));
      if (states.every(status => status === 'ready')) break;
      await delay(100, undefined, { signal });
    } while (clock() < readyBy);
    assert.deepEqual(states, ['ready', 'ready'], 'stock P1-P2 workers must establish Signal over the real Relay');
    console.log('PASS native own-device workers established the P1-P2 session over real HTTPS');
    const stopRuntimes = () => Promise.all(runtimes.map(({ worker }) => worker.stop()));
    await exerciseDelivery({ c, p1, p2, api, episodeId, closers, choiceFor, scopeFor, signal, requireCurrent, serverId, stopRuntimes, reactivationOrder });
    await exerciseClosure({ c, p1, p2, episodeId, runtimes, closedNotifications, signal, requireCurrent });
  } finally {
    controller.abort();
    await Promise.allSettled(runtimes.map(({ worker }) => worker.stop()));
    for (const close of closers.reverse()) close();
    for (const party of rooms) {
      try { await party.storage.close(); } finally { party.key.fill(0); }
    }
  }
}

async function exerciseClosure({ c, p1, p2, episodeId, runtimes, closedNotifications, signal, requireCurrent }) {
  const localProfileId = p1.local.profileId;
  const peerProfileId = c.local.profileId;
  const pairStore = storage => new FriendsPairStore({ storage, localProfileId });
  await p1.storage.transaction(async tx => {
    const pairs = pairStore(p1.storage);
    const snapshot = await pairs.readPairFromTransaction(tx, localProfileId, peerProfileId);
    const nowMs = clock();
    assert.equal(acceptedFriendsEpisode(snapshot.pair, localProfileId, peerProfileId), episodeId);
    const transition = applyFriendshipEvent({ localProfileId, peerProfileId, previous: snapshot.pair, nowMs, maximumRequests: 1,
      event: { kind: 'block', actorProfileId: localProfileId, expectedRevision: snapshot.pair.revision } });
    assert.equal(await pairs.compareAndSetPairFromTransaction(tx, localProfileId, peerProfileId, snapshot,
      { ...snapshot, pair: transition.nextState }), true);
    const original = (await listTemporaryConsentsFromTransaction(tx, { localProfileId, nowMs })).find(entry => entry.job.peerProfileId === peerProfileId);
    assert.ok(original?.active);
    assert.deepEqual(await recordLocalFriendsClosureFromTransaction(tx, { localProfileId, peerProfileId,
      previous: snapshot.pair, next: transition.nextState, action: 'block', nowMs,
      temporaryRooms: [{ ...original.binding, expiresAtMs: original.active.expiresAtMs }] }), { queued: true });
    await clearFriendsRelationshipProofFromTransaction(tx, { localProfileId, peerProfileId });
  });
  assert.equal((await pairStore(p2.storage).readPair(localProfileId, peerProfileId)).pair.blocked, false);
  for (const { worker } of runtimes) worker.wake();
  const closeBy = clock() + 20_000;
  while (!closedNotifications.length && clock() < closeBy) await delay(100, undefined, { signal });
  assert.deepEqual(closedNotifications, [['P2', localProfileId, peerProfileId]]);
  const closed = await pairStore(p2.storage).readPair(localProfileId, peerProfileId);
  assert.equal(closed.pair.blocked, true);
  assert.equal(closed.pair.friendSinceMs, null);
  const revokeOriginal = createNativeTemporaryFriendsConsent(p1.terms);
  await processTemporaryFriendsConsents({ storage: p1.storage, localProfileId, signal, requireCurrent,
    acquire: revokeOriginal.acquire, now: clock });
  const [retired] = await p2.storage.transaction(tx => listRetiredTemporarySiblingRoutesFromTransaction(tx,
    { storage: p2.storage, localProfileId, localDeviceId: p2.local.deviceId, nowMs: clock() }));
  assert.equal(retired.episodeId, episodeId);
  const revokeSibling = createTemporarySiblingRevoker(p2.terms);
  assert.equal(await revokeSibling({ storage: p2.storage, route: retired, signal, requireCurrent }), true);
  for (const party of [p1, p2]) {
    assert.equal(await c.direct.acquireRoute({ storage: c.storage, profileId: peerProfileId, peerId: localProfileId,
      peerDeviceId: party.local.deviceId, temporaryRoom: c.room, signal, requireCurrent }), null);
  }
  console.log('PASS stock own-device propagation closes the accepted episode on P2 and both exact temporary Relay routes are revoked');
}

async function exerciseDelivery({ c, p1, p2, api, episodeId, closers, choiceFor, scopeFor, signal, requireCurrent, serverId, stopRuntimes, reactivationOrder }) {
  async function openSync(party, role) {
    const scope = choiceFor(party);
    const selected = await readTemporaryOwnDeviceSelection(scope);
    const approval = await acquireTemporaryOwnDeviceApproval(scope, { expectedRevision: selected.choice.revision, clock });
    assert.ok(approval);
    closers.push(approval.release);
    const choice = await readOwnDeviceRelayChoice(scope, scope.peerDeviceId);
    assert.equal(choice.route, null);
    const withOwnSelection = work => retainOwnDeviceRelayChoice(scope, scope.peerDeviceId, choice, () => approval.withCurrent(work));
    const approved = Object.freeze({ ...approval, withCurrent: withOwnSelection });
    const relay = await acquireNativeTemporaryOwnDeviceRelay({ ...party.terms, ...scope, serverId, expected: party.room,
      expectedRosterHead: party.rosterHead });
    assert.ok(relay);
    closers.push(relay.release);
    const capability = await relay.acquireCapability(role, { approval: approved, api, signal });
    assert.ok(capability);
    const mailbox = await openOwnDeviceRelayMailbox({ capability, signal });
    closers.push(mailbox.close);
    return { capability, mailbox, withOwnSelection };
  }
  const sender = await openSync(p1, 'sender');
  const recipient = await openSync(p2, 'recipient');
  const profileId = c.local.profileId;
  const peerId = p1.local.profileId;
  function sync(party, capability) {
    return createDMOwnDeviceSync({ api, storage: party.storage, capability, clock,
      relationship: { peerId: profileId, localRoot: party.root.deviceKey, peerRoot: c.root.deviceKey, requireCurrent } });
  }
  const outgoing = sync(p1, sender.capability);
  const stageDeadline = clock() + 10_000;
  let staged;
  do {
    staged = await withCurrentStagedFriendsRelationship({ storage: p2.storage, capability: recipient.capability,
      localRoot: p2.root.deviceKey, peerRoot: c.root.deviceKey, signal, requireCurrent, clock }, (_tx, evidence) => evidence);
    if (staged) break;
    await delay(100, undefined, { signal });
  } while (clock() < stageDeadline);
  assert.equal(staged?.evidence.episodeId, episodeId);
  const publication = await outgoing.planRelationship({ expiresAtMs: Math.min(clock() + 24_000, sender.capability.context.expiresAtMs) });
  assert.equal(publication.status, 'settled', 'stock worker transferred the signed episode');
  await stopRuntimes();
  console.log('PASS stock own-device dispatch durably transferred the signed original contact episode');
  assert.equal(await new FriendsPairStore({ storage: p2.storage, localProfileId: peerId }).readPair(peerId, profileId), null);

  const temporary = createNativeFriendsDirectOutbox({ ...c.terms, acquireRoute: c.direct.acquireRoute, withTextRecipients: c.direct.withTextRecipients,
    textTTL: recoverReceipt ? 14_000 : 25_000, temporaryRoute: true, requireCompleteTextRoster: true, enableTemporaryPendingText: true,
    prepareTemporarySiblingBootstrap: createNativeTemporarySiblingSignalBootstrap({ api, acquireRoute: c.direct.acquireRoute, clock }) });
  const outbox = bindTemporaryFriendsDelivery({ temporary,
    primary: { stage() { assert.fail('Temporary delivery must never fall back to a public route'); }, outbox: {}, inbox: {} } });
  const pair = await new FriendsPairStore({ storage: c.storage, localProfileId: profileId }).readPair(profileId, peerId);
  const stage = (messageId, text) => outbox.stage({ store: c.storage, profileId, peerId, messageId, text,
    expectedPairRevision: pair.pair.revision, friendSinceMs: pair.pair.friendSinceMs, temporaryRoom: c.room, signal, requireCurrent });
  const queue = () => listStagedOutgoingDMText({ storage: c.storage, senderProfileId: profileId, senderDeviceId: c.local.deviceId, nowMs: clock() });
  assert.deepEqual(await stage(id(), 'hold until every selected recipient can receive'), { status: 'temporary-devices-unavailable' });
  assert.equal((await queue()).items.length, 0);
  const pending = () => c.storage.transaction(tx => listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId }));
  assert.deepEqual(await pending(), []);

  const invite = { storage: c.storage, localProfileId: profileId, peerProfileId: peerId, peerRoot: p1.root.deviceKey,
    anchorPeerDeviceId: p1.local.deviceId, siblingDeviceId: p2.local.deviceId, temporaryRoom: c.room, signal, requireCurrent };
  const receive = { storage: p2.storage, capability: recipient.capability, localRoot: p2.root.deviceKey, peerRoot: c.root.deviceKey,
    peerDeviceId: c.local.deviceId, temporaryRoom: p2.room, signal, requireCurrent, withOwnSelection: recipient.withOwnSelection };
  assert.equal((await c.sibling.request(invite))?.status, 'pending');
  assert.deepEqual(await p2.sibling.collect(receive, trusted => trusted.episodeId === episodeId), { status: 'waiting' });
  for (const [party, candidate, ownDevice] of [[c, await c.sibling.request(invite), undefined],
    [p2, await p2.sibling.collect(receive), recipient.capability]]) {
    assert.ok(candidate, party.name + ' active native sibling candidate');
    try {
      const proof = readNativeTemporarySiblingConsent(candidate);
      assert.equal(proof?.episodeId, episodeId);
      assert.equal(proof?.pin, party === c ? p2.pin : c.pin);
      assert.deepEqual(await installVerifiedTemporarySiblingRelationship({ storage: party.storage, candidate, ownDevice,
        localRoot: party.root.deviceKey, signal, requireCurrent, clock }), { status: 'installed' });
    } finally { candidate.release(); }
  }
  console.log('PASS native C and P2 agree the exact temporary sibling route from the signed evidence and current rosters');

  const firstText = 'The same queued message is independently delivered to P1 and P2';
  const firstMessageId = id();
  const timeline = () => c.storage.transaction(tx => tx.readConversationTimeline({ profileId, peerId, nowMs: clock() }));
  assert.deepEqual(await stage(firstMessageId, firstText), { status: 'waiting-for-devices' });
  assert.equal((await queue()).items.length, 0);
  const saved = await pending();
  assert.equal(saved.length, 1);
  assert.equal(saved[0].messageId, firstMessageId);
  assert.equal(saved[0].text, firstText);
  assert.deepEqual(saved[0].temporaryRoom, c.room);
  await c.storage.close();
  c.storage = c.open('open');
  assert.deepEqual(await pending(), saved, 'the waiting message survives protected reopen before key publication');
  const readFirstMessage = async () => (await timeline()).items.filter(item => item.messageId === firstMessageId)
    .map(item => [item.messageId, item.text, item.sentAtMs, item.deliveryStatus]);
  const queuedHistory = [[firstMessageId, firstText, saved[0].createdAtMs, 'queued']];
  assert.deepEqual(await readFirstMessage(), queuedHistory);
  const runPending = () => outbox.processPendingText({ storage: c.storage, profileId, signal, requireCurrent });
  assert.equal((await runPending()).committed, 0);
  assert.equal((await queue()).items.length, 0);
  const publishPreKey = lifetimeMs => publishTemporarySiblingSignalPreKey({ ...p2.terms, storage: p2.storage,
    temporaryRoom: p2.room, ...p2.local, rosterHead: p2.rosterHead, signal, requireCurrent, lifetimeMs, slots: 1 });
  const lifetimeMs = reactivationOrder ? 8_000 : 30_000;
  assert.equal(await publishPreKey(lifetimeMs), true);
  const publishedBy = clock();
  assert.equal((await runPending()).committed, 1);
  assert.deepEqual(await pending(), []);
  assert.equal((await queue()).items.length, 2);
  assert.deepEqual(await readFirstMessage(), queuedHistory, 'preparing the copies preserves the existing history entry');
  console.log('PASS missing one-time prekey keeps the exact logical message durable across reopen; the normal worker atomically promotes both copies');
  await exerciseText({ c, p1, p2, api, closers, scopeFor, signal, requireCurrent, stage, queue, outbox, profileId, peerId, firstMessageId,
    renewal: reactivationOrder ? { allocationExpiresBy: publishedBy + lifetimeMs, publishPreKey, order: reactivationOrder } : null });
}

async function exerciseText({ c, p1, p2, api, closers, scopeFor, signal, requireCurrent, stage, queue, outbox, profileId, peerId, firstMessageId, renewal }) {
  const rooms = [c, p1, p2];
  async function openPoller(party) {
    const inboxProvider = createTemporaryFriendsDirectInbox({ ...party.terms, acquireRoute: party.direct.acquireRoute });
    const ready = Promise.withResolvers();
    let route;
    const stop = inboxProvider.subscribeRoutes({ ...scopeFor(party), deviceId: party.local.deviceId,
      replaceRoutes: routes => { [route] = routes; if (route) ready.resolve(route); } });
    closers.push(stop);
    await Promise.race([ready.promise, delay(3000, undefined, { signal }).then(() => assert.fail(party.name + ' has no Inbox route'))]);
    async function poll() {
      assert.ok(route);
      const inbox = await route.open(signal);
      assert.ok(inbox, party.name + ' scoped Inbox did not open');
      try {
        return await route.processPage({ inbox, local: party.local, signal, mayProceed: requireCurrent,
          resolvePeer: (address, operationSignal, fetchSignalIdentity, route, envelopeId) => inboxProvider.resolvePeer({
            address, signal: operationSignal, route, envelopeId, store: party.storage, requireCurrent, fetchSignalIdentity,
          }) });
      }
      finally { route.close(inbox); }
    }
    return { poll, stop };
  }
  const pollers = await Promise.all(rooms.map(openPoller));
  async function round(kind, text, preparedMessageId) {
    const recovering = recoverReceipt && preparedMessageId !== undefined;
    const holdReceiptUntilSuccessor = recovering && !!renewal;
    const messageId = preparedMessageId ?? id();
    if (!preparedMessageId) assert.equal((await stage(messageId, text)).status, 'staged');
    const { items } = await queue();
    const copies = renewal ? items.filter(item => item.messageId === messageId) : items;
    assert.equal(copies.length, 2);
    const byDevice = new Map(copies.map(({ address }) => [address.recipientDeviceId, address]));
    const sent = await processRelayOutboxPage({ storage: c.storage, local: c.local, signal, mayProceed: requireCurrent,
      ...(renewal && { shouldAttempt: address => byDevice.get(address.recipientDeviceId)?.envelopeId === address.envelopeId }),
      resolveRoute: (address, operationSignal) => outbox.outbox.resolveRoute(address, operationSignal,
        { storage: c.storage, requireCurrent }), now: clock });
    assert.equal(sent.accepted, 2);
    for (const [index, party] of [[1, p1], [2, p2]]) {
      const address = byDevice.get(party.local.deviceId);
      assert.ok(address);
      const saved = await c.storage.transaction(tx => tx.getOutgoing(address));
      assert.equal(saved.ciphertext[0], party === p2 ? kind : api.CiphertextMessageType.Whisper);
      assert.equal(saved.receiptDigest, null, 'Relay PubAck is not a device receipt');
      const arrived = await pollers[index].poll();
      assert.equal(arrived.processed, recovering && party === p2 ? 0 : 1, party.name + ' Inbox ' + JSON.stringify(arrived));
      const stored = await party.storage.transaction(tx => tx.getIncoming(address));
      assert.equal(stored?.messageId, messageId);
      assert.equal(stored?.receipt[0], api.CiphertextMessageType.Whisper);
    }
    const acknowledged = await pollers[0].poll();
    assert.equal(acknowledged.processed, recovering ? 1 : 2, 'C Inbox ' + JSON.stringify(acknowledged));
    if (recovering && !holdReceiptUntilSuccessor) {
      const exact = byDevice.get(p2.local.deviceId);
      const before = await c.storage.transaction(tx => tx.getOutgoing(exact));
      assert.equal(before.receiptDigest, null, 'the normal receipt was dropped');
      const dispatcher = party => createTemporarySiblingDispatcher({ ...party.terms, sibling: party.sibling,
        reconcileReceipt: createTemporarySiblingReceiptReconciler({ api, acquireRoute: party.direct.acquireRoute }),
      })(scopeFor(party));
      const receive = dispatcher(p2);
      const send = dispatcher(c);
      await receive.poll();
      const originalEvidence = await c.storage.transaction(tx => readOutgoingDMTextEvidenceFromTransaction(tx, exact));
      assert.ok(originalEvidence?.expiresAtMs);
      const wait = originalEvidence.expiresAtMs - clock();
      if (wait >= 0) await delay(wait + 15, undefined, { signal });
      assert.equal(await send.poll(), true);
      const after = await c.storage.transaction(tx => tx.getOutgoing(exact));
      assert.deepEqual(after.ciphertext, before.ciphertext, 'recovery does not retransmit or reencrypt the message');
      const savedReceipt = (await p2.storage.transaction(tx => tx.getIncoming(exact))).receipt;
      assert.equal(after.receiptDigest, createHash('sha256').update(savedReceipt).digest('hex'));
      assert.equal(await send.poll(), false, 'a receipt settles the same outbox entry exactly once');
      await receive.poll();
      console.log('PASS native recovery fetched and applied the saved receipt after the original envelope expired');
    }
    for (const address of byDevice.values()) {
      const digest = (await c.storage.transaction(tx => tx.getOutgoing(address))).receiptDigest;
      if (holdReceiptUntilSuccessor && address.recipientDeviceId === p2.local.deviceId) assert.equal(digest, null);
      else assert.match(digest, /^[a-f0-9]{64}$/);
    }
    return byDevice;
  }
  const p2Route = await p2.direct.acquireRoute({ storage: p2.storage, profileId: peerId, peerId: profileId,
    peerDeviceId: c.local.deviceId, temporaryRoom: p2.room, signal, requireCurrent, localOnly: true });
  assert.ok(p2Route);
  const priorBinding = p2Route.routeBinding;
  const { digest: consentDigest } = priorBinding;
  const distinctConsentDigest = createHash('sha256').update('independent test consent').update(consentDigest).digest('hex');
  p2Route.release();
  const signalBinding = createDMSignalBinding({ api, local: p2.local,
    peer: { ...c.local, publicKey: api.PublicKey.deserialize(Buffer.from(c.pin, 'base64url')) } });
  const readSessions = tx => Promise.all([
    signalBinding(tx).hasCurrentSession(), signalBinding(temporarySiblingSignalState(tx, p2.room, consentDigest)).hasCurrentSession(),
    signalBinding(temporarySiblingSignalState(tx, p2.room, distinctConsentDigest)).hasCurrentSession(),
  ]);
  assert.deepEqual(await p2.storage.transaction(readSessions), [false, false, false], 'no previous device supplied P2 Signal session');
  const first = await round(api.CiphertextMessageType.PreKey, null, firstMessageId);
  console.log(recoverReceipt && renewal
    ? 'PASS initial P2 PreKey was processed and its authenticated device receipt stayed locally saved after publication failed'
    : 'PASS real P1 Whisper and P2 first PreKey with two authenticated Whisper device receipts');
  assert.deepEqual(await p2.storage.transaction(readSessions), [false, true, false], 'same endpoints under another consent cannot load the established ratchet');
  if (renewal) {
    await exerciseReactivation({ c, p1, p2, api, priorBinding, signalBinding, signal, requireCurrent, stage, queue, outbox, first, round, renewal,
      holdReceiptUntilSuccessor: recoverReceipt,
      reopenVoter: async party => {
        pollers[0].stop();
        pollers[2].stop();
        await party.storage.close();
        party.storage = party.open('open');
      }, refreshInbox: async () => {
        [pollers[0], pollers[2]] = await Promise.all([openPoller(c), openPoller(p2)]);
      } });
    for (const party of rooms) assert.notEqual(readFileSync(party.db).subarray(0, 16).toString('ascii'), 'SQLite format 3\0');
    return;
  }
  await round(api.CiphertextMessageType.Whisper, 'Both previously confirmed devices now receive ordinary Whisper ciphertext');
  await p2.storage.close();
  p2.storage = p2.open('open');
  assert.ok(await p2.storage.transaction(tx => tx.getIncoming(first.get(p2.local.deviceId))));
  assert.deepEqual(await p2.storage.transaction(readSessions), [false, true, false], 'consent isolation survives protected reopen');
  for (const party of rooms) assert.notEqual(readFileSync(party.db).subarray(0, 16).toString('ascii'), 'SQLite format 3\0');
  console.log('PASS native strict temporary fan-out: independent P1 Whisper and P2 PreKey, two authenticated Whisper receipts, subsequent Whisper and protected reopen');
}

async function exerciseReactivation({ c, p1, p2, api, priorBinding, signalBinding, signal, requireCurrent, stage, queue, outbox, first, round, renewal,
  holdReceiptUntilSuccessor, reopenVoter, refreshInbox }) {
  const messageId = id();
  const committedAddress = first.get(p2.local.deviceId);
  const readOutgoing = address => c.storage.transaction(tx => tx.getOutgoing(address));
  const committedPacket = await readOutgoing(committedAddress);
  const savedReceipt = (await p2.storage.transaction(tx => tx.getIncoming(committedAddress))).receipt;
  assert.equal(committedPacket.receiptDigest, holdReceiptUntilSuccessor ? null : createHash('sha256').update(savedReceipt).digest('hex'));
  let old, unaffected, submittedOldPacket;
  if (holdReceiptUntilSuccessor) {
    const evidence = await c.storage.transaction(tx => readOutgoingDMTextEvidenceFromTransaction(tx, committedAddress));
    assert.ok(evidence && !evidence.acknowledged, 'the recipient processed the old text but its device receipt was lost');
    old = { address: committedAddress, messageId: evidence.messageId, expiresAtMs: evidence.expiresAtMs };
    submittedOldPacket = committedPacket;
  } else {
    assert.equal((await stage(messageId, 'The old queued packet must never cross the successor route')).status, 'staged');
    const { items: oldCopies } = await queue();
    assert.equal(oldCopies.length, 2);
    old = oldCopies.find(item => item.address.recipientDeviceId === p2.local.deviceId);
    unaffected = oldCopies.find(item => item.address.recipientDeviceId === p1.local.deviceId);
    assert.equal(old?.messageId, messageId);
    assert.equal(unaffected?.messageId, messageId);
    const oldPacket = await readOutgoing(old.address);
    assert.equal(oldPacket.ciphertext[0], api.CiphertextMessageType.Whisper);
    assert.equal(oldPacket.receiptDigest, null);
    const predecessorSubmit = await processRelayOutboxPage({ storage: c.storage, local: c.local, signal, mayProceed: requireCurrent,
      shouldAttempt: address => address.envelopeId === old.address.envelopeId && address.recipientDeviceId === p2.local.deviceId,
      resolveRoute: (address, operationSignal) => outbox.outbox.resolveRoute(address, operationSignal,
        { storage: c.storage, requireCurrent }), now: clock });
    assert.equal(predecessorSubmit.accepted, 0, 'the Relay committed the old packet but its response was lost');
    assert.equal(predecessorSubmit.failed + predecessorSubmit.deferred, 1);
    submittedOldPacket = await readOutgoing(old.address);
    assert.deepEqual(submittedOldPacket.ciphertext, oldPacket.ciphertext, 'lost HTTP reply cannot re-encrypt the old packet');
  }

  const remaining = renewal.allocationExpiresBy - clock();
  if (remaining >= 0) await delay(remaining + 25, undefined, { signal });
  if (!holdReceiptUntilSuccessor) assert.ok(old.expiresAtMs > clock(), 'the predecessor text is still live immediately before renewal');
  const input = (party, other) => ({ storage: party.storage, temporaryRoom: party.room,
    predecessor: priorBinding.digest, localProfileId: party.local.profileId, localDeviceId: party.local.deviceId,
    peerProfileId: other.local.profileId, peerDeviceId: other.local.deviceId, signal, requireCurrent });
  const currentBinding = async (party, other) => {
    const route = await party.direct.acquireRoute({ storage: party.storage, profileId: party.local.profileId,
      peerId: other.local.profileId, peerDeviceId: other.local.deviceId, temporaryRoom: party.room, signal, requireCurrent, localOnly: true });
    try { return route?.routeBinding; }
    finally { route?.release(); }
  };
  const retained = createNativeTemporarySiblingReactivation(c.terms);
  const sibling = createNativeTemporarySiblingReactivation(p2.terms);
  const sender = {};
  const handlersFor = (party, other, control, approve) => {
    const handlers = new Map();
    registerTemporarySiblingRenewalIPC({ ipcMain: { handle: (name, handle) => handlers.set(name, handle) },
      authorized: event => assert.equal(event, sender), captureDocument: () => () => assert.ok(requireCurrent()),
      captureForeground: () => () => assert.ok(requireCurrent()), renewal: control, clock,
      withAccess: work => work({ storage: party.storage, profileId: party.local.profileId, localDeviceId: party.local.deviceId,
        signal, requireCurrent }),
      async confirm(review) {
        assert.deepEqual(review, { peerId: other.local.profileId, peerDeviceId: other.local.deviceId });
        return approve();
      },
    });
    return {
      list: () => handlers.get('friends-temporary-delivery-renewals')(sender, party.room.serverId),
      renew: (target = other.local.deviceId) =>
        handlers.get('friends-temporary-delivery-renew')(sender, party.room.serverId, other.local.profileId, target),
    };
  };
  let approve = false;
  const senderIPC = handlersFor(c, p2, retained, () => approve);
  const receiverIPC = handlersFor(p2, c, sibling, () => true);
  const savedApproval = scope => scope.storage.transaction(async tx => {
    const nowMs = clock();
    const row = await readTemporarySiblingReactivationRouteFromTransaction(tx, { ...scope, nowMs });
    return row && await readTemporarySiblingApproval(tx, row, nowMs);
  });
  assert.deepEqual(await senderIPC.list(), { status: 'ready', routes: [
    { peerId: p2.local.profileId, peerDeviceId: p2.local.deviceId, pending: false },
  ] });
  assert.deepEqual(await senderIPC.renew(p1.local.deviceId), { status: 'unavailable' });
  assert.deepEqual(await senderIPC.renew(), { status: 'cancelled' });
  assert.equal(await savedApproval(input(c, p2)), null, 'cancelling the trusted confirmation saves no vote');
  approve = true;
  const reverseVotes = renewal.order === 'sibling-first';
  const [firstParty, secondParty] = reverseVotes ? [p2, c] : [c, p2];
  const [firstIPC, secondIPC] = reverseVotes ? [receiverIPC, senderIPC] : [senderIPC, receiverIPC];
  const firstWorker = reverseVotes ? sibling : retained;
  const firstVote = await firstIPC.renew();
  const firstOffer = (await savedApproval(input(firstParty, secondParty)))?.offer;
  assert.ok(firstOffer && firstOffer.digest !== priorBinding.digest, 'the first vote must be durable before its POST');
  assert.deepEqual(firstVote, { status: 'waiting' });
  assert.equal((await currentBinding(c, p2))?.digest, priorBinding.digest);
  assert.deepEqual(await currentBinding(p2, c), priorBinding);
  const secondOldBinding = await currentBinding(secondParty, firstParty);
  assert.deepEqual(await secondIPC.renew(), { status: 'unavailable' }, 'the committed vote reply is lost');
  assert.deepEqual(await currentBinding(secondParty, firstParty), secondOldBinding, 'a lost reply cannot locally install an unverified successor');
  const beforeReopen = await savedApproval(input(secondParty, firstParty));
  assert.equal(beforeReopen?.offer.digest, firstOffer.digest);
  await reopenVoter(secondParty);
  assert.deepEqual(await savedApproval(input(secondParty, firstParty)), beforeReopen, 'the exact locally approved vote survives SQLCipher reopen');
  const committed = await createNativeTemporarySiblingReactivation(secondParty.terms).resume(input(secondParty, firstParty));
  assert.deepEqual(committed, { status: 'committed', predecessor: priorBinding.digest, digest: firstOffer.digest,
    sendRevision: secondOldBinding.sendRevision + 1, receiveRevision: secondOldBinding.receiveRevision + 1,
    expiresAtMs: firstOffer.routeExpiresAtMs });
  const worker = createTemporarySiblingDispatcher({ ...firstParty.terms, renewal: firstWorker, sibling: firstParty.sibling })({
    storage: firstParty.storage, profileId: firstParty.local.profileId, signal, requireCurrent,
  });
  assert.equal(await worker.poll(), true, 'the stock worker settles a locally approved vote without another prompt');
  const otherRoute = { ...committed, sendRevision: committed.receiveRevision, receiveRevision: committed.sendRevision };
  for (const [party, other, expected] of [[firstParty, secondParty, otherRoute], [secondParty, firstParty, committed]]) {
    assert.deepEqual(await currentBinding(party, other), { digest: expected.digest, sendRevision: expected.sendRevision,
      receiveRevision: expected.receiveRevision });
    assert.equal(await createNativeTemporarySiblingReactivation(party.terms).resume(input(party, other)), null);
  }

  if (!holdReceiptUntilSuccessor) assert.ok(old.expiresAtMs > clock(), 'the predecessor text is still within its own expiry after the cut');
  if (holdReceiptUntilSuccessor) {
    assert.equal((await queue()).items.some(item => item.address.envelopeId === old.address.envelopeId), false);
  } else assert.deepEqual((await queue()).items, [unaffected]);
  assert.equal(await c.storage.transaction(tx => readStagedOutgoingDMTextFromTransaction(tx,
    { storage: c.storage, address: old.address, nowMs: clock() })), null);
  const afterCutSubmit = await processRelayOutboxPage({ storage: c.storage, local: c.local, signal, mayProceed: requireCurrent,
    shouldAttempt: address => address.envelopeId === old.address.envelopeId && address.recipientDeviceId === p2.local.deviceId,
    resolveRoute: (address, operationSignal) => outbox.outbox.resolveRoute(address, operationSignal,
      { storage: c.storage, requireCurrent }), now: clock });
  assert.equal(afterCutSubmit.accepted + afterCutSubmit.failed + afterCutSubmit.deferred, 0,
    'the successor cannot resubmit the published predecessor packet');
  const afterExpiry = Math.max(old.expiresAtMs, unaffected?.expiresAtMs ?? 0) + 1;
  const history = await c.storage.transaction(tx => tx.readConversationTimeline({ profileId: c.local.profileId,
    peerId: p2.local.profileId, nowMs: afterExpiry }));
  const oldHistory = history.items.find(item => item.messageId === old.messageId);
  assert.equal(oldHistory?.deliveryStatus, holdReceiptUntilSuccessor ? 'device-delivered' : 'delivery-uncertain',
    'another device may confirm the logical message while the exact P2 copy remains unconfirmed');
  assert.equal(oldHistory.canRetryText, undefined);

  const sessions = tx => Promise.all([priorBinding.digest, committed.digest].map(digest =>
    signalBinding(temporarySiblingSignalState(tx, p2.room, digest)).hasCurrentSession()));
  assert.deepEqual(await p2.storage.transaction(sessions), [true, false]);
  await refreshInbox();
  assert.equal(await renewal.publishPreKey(30_000), true);
  const fresh = await round(api.CiphertextMessageType.PreKey, 'A new message uses only the newly approved sibling scope');
  assert.notEqual(fresh.get(p2.local.deviceId).envelopeId, old.address.envelopeId);
  assert.deepEqual(await p2.storage.transaction(sessions), [true, true]);
  if (holdReceiptUntilSuccessor) assert.deepEqual((await p2.storage.transaction(tx => tx.getIncoming(old.address))).receipt, savedReceipt);
  else assert.equal(await p2.storage.transaction(tx => tx.getIncoming(old.address)), null);
  assert.deepEqual(await readOutgoing(old.address), submittedOldPacket, 'the published predecessor ciphertext and uncertain send state are unchanged');
  assert.deepEqual(await readOutgoing(committedAddress), committedPacket, 'previously acknowledged outgoing ciphertext and receipt digest are unchanged');
  assert.deepEqual((await p2.storage.transaction(tx => tx.getIncoming(committedAddress))).receipt, savedReceipt);
  console.log(holdReceiptUntilSuccessor
    ? 'PASS lost P2 device receipt stayed unconfirmed across the two-vote successor; the old packet was not retried and a fresh PreKey delivered'
    : 'PASS real Go accepted predecessor with lost reply, two-vote successor, no old retry, old delivery uncertain and fresh Signal PreKey scope');
}

app.whenReady().then(exercise).finally(async () => {
  for (const name of ['C', 'P1', 'P2']) {
    const target = path.resolve(directory, name);
    assert.equal(path.dirname(target), path.resolve(directory));
    await rm(target, { recursive: true, force: true });
  }
}).then(() => app.exit(0), error => {
  console.error(error.stack);
  app.exit(1);
});
