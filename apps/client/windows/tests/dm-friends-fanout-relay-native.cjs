'use strict';

const assert = require('node:assert/strict');
const { createHash, createPrivateKey, randomBytes } = require('node:crypto');
const { setTimeout: delay } = require('node:timers/promises');
const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
const { createDMSignalBinding, provisionDMSignalPreKeys, readDMLocalSignalRegistration } = require('../electron/dm-signal-binding.cjs');
const { createDMInteractiveOutbox } = require('../electron/dm-interactive-outgoing.cjs');
const { nativeInteractiveScope } = require('../electron/friends-native-interactive-scope.cjs');
const { processRelayInteractiveOutboxPage } = require('../electron/dm-relay-interactive-outbox-worker.cjs');
const { processRelayInboxPage } = require('../electron/dm-relay-delivery.cjs');
const { listStagedOutgoingDMText } = require('../electron/dm-outgoing-text.cjs');
const { createFriendsNativeConsentProvider } = require('../electron/friends-native-consent-provider.cjs');
const { createFriendsRelayDiagnostics } = require('../electron/friends-relay-diagnostics.cjs');
const { writeNotificationPreferences } = require('../electron/friends-notification-preferences.cjs');
const { readDMTextMutationReceipt } = require('../electron/dm-text-mutation-receive.cjs');
const { readDMSharedPinReceipt } = require('../electron/dm-shared-pin-receive.cjs');
const { outgoingAcceptanceKey } = require('../electron/dm-outgoing-history.cjs');
const { createNativeFriendsDirectMessaging } = require('../electron/friends-native-direct-messaging.cjs');
const { readPendingSiblingConsentIntentsFromTransaction } = require('../electron/friends-accepted-consent.cjs');
const { listPendingFriendsTextFromTransaction } = require('../electron/friends-pending-text.cjs');
const { createFriendsSiblingConsentRequestWorker } = require('../electron/friends-sibling-consent-request.cjs');
const { createFriendsAlternateConsentReceiver, createFriendsSiblingConsentReceiver } = require('../electron/friends-sibling-consent-receiver.cjs');
const { createFriendsAlternateDeviceRequests } = require('../electron/friends-alternate-device-requests.cjs');
const { createFriendsSiblingSignalClaim } = require('../electron/friends-sibling-signal-claim.cjs');
const { acceptedConsentBinding, listFriendsDirectRoutes, noteFriendsDirectRouteFromTransaction,
  queueFriendsConsentRevocationsFromTransaction, trackFriendsConsentFromTransaction } =
  require('../electron/friends-consent-revocations.cjs');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('../electron/friends-accepted-episode.cjs');
const { readLifecycleAuthorsFromTransaction, readLifecycleOriginFromTransaction } =
  require('../electron/friends-lifecycle-freshness.cjs');
const { readPrivateContactCardRoutes } = require('../electron/friends-contact-card.cjs');
const { FriendsRelayAdmissions } = require('../electron/friends-relay-admissions.cjs');
const { FriendsRelaySelections } = require('../electron/friends-relay-selections.cjs');
const { signFriendsSignalIdentityProof, verifyFriendsSignalIdentityProof } = require('../electron/friends-signal-identity.cjs');
const { readFriendsSignalIdentity } = require('../electron/friends-signal-local-setup.cjs');
const { prepareFriendsSignalPreKey, markFriendsSignalPreKeyPublished } = require('../electron/friends-signal-prekey-pool.cjs');
const { signFriendsSignalPreKeyProof } = require('../electron/friends-signal-prekey.cjs');
const { dmReadReceiptAddress, readDMReadReceiptRecord, readDMReadReceiptEvidenceFromTransaction } = require('../electron/dm-read-receipt.cjs');

const newId = () => randomBytes(32).toString('hex');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const pairRevision = 1;
const requireCurrent = () => true;
const text = 'One logical Friends message addressed independently to two devices';

function addressOf(sender, receiver, envelopeId = newId()) {
  return { senderProfileId: sender.local.profileId, senderDeviceId: sender.local.deviceId,
    recipientProfileId: receiver.local.profileId, recipientDeviceId: receiver.local.deviceId, envelopeId };
}

async function fixturePin(api, party, peer, proof, clock) {
  const { profileId } = party.local;
  const input = { localProfileId: profileId, pinnedRoot: peer.root.profileKey, nowMs: clock() };
  const signed = await party.rosters.readStoredProof(input);
  const device = await party.rosters.readCurrentDevice({ ...input, proof: signed, deviceId: peer.local.deviceId });
  assert.ok(device);
  const verified = verifyFriendsSignalIdentityProof({ api, proof, peerProfileId: peer.local.profileId, nowMs: clock(),
    device: { ...device, peerProfileId: peer.local.profileId } });
  assert.ok(verified);
  return Buffer.from(verified.publicKey.serialize()).toString('base64url');
}

// Establish each real native Signal session through an ordinary signed EC/PQ
// bundle and reverse ciphertext. Only transport of these two bootstrap packets
// is in-process. The DM packets and device receipts below traverse the Relay.
async function prepareFixtureBundle({ api, recipient, clock }) {
  const identity = await recipient.storage.transaction(tx => readFriendsSignalIdentity(api, tx, recipient.local));
  assert.ok(identity?.privateKey);
  const { privateKey, registrationId } = identity;
  const oneTime = api.PrivateKey.generate();
  const signed = api.PrivateKey.generate();
  const pq = api.KEMKeyPair.generate();
  const signedPublicKey = signed.getPublicKey();
  const signedSignature = privateKey.sign(signedPublicKey.serialize());
  const pqPublicKey = pq.getPublicKey();
  const pqSignature = privateKey.sign(pqPublicKey.serialize());
  const preKeys = { ec: api.PreKeyRecord.new(21, oneTime.getPublicKey(), oneTime),
    signed: api.SignedPreKeyRecord.new(22, clock(), signedPublicKey, signed, signedSignature),
    kyber: api.KyberPreKeyRecord.new(23, clock(), pq, pqSignature) };
  const bundle = api.PreKeyBundle.new(registrationId, 1, 21, oneTime.getPublicKey(), 22, signedPublicKey,
    signedSignature, privateKey.getPublicKey(), 23, pqPublicKey, pqSignature);
  await recipient.storage.transaction(tx => provisionDMSignalPreKeys(tx, recipient.local, preKeys));
  return bundle;
}

async function exchangeFixturePreKeys({ api, sender, recipient, senderPin, recipientPin, clock }) {
  const bundle = await prepareFixtureBundle({ api, recipient, clock });
  const bind = (party, peer, pin) => createDMSignalBinding({ api, local: party.local,
    peer: { ...peer.local, publicKey: api.PublicKey.deserialize(Buffer.from(pin, 'base64url')) } });
  const outgoing = bind(sender, recipient, recipientPin);
  const incoming = bind(recipient, sender, senderPin);
  const address = addressOf(sender, recipient);
  const forward = Buffer.from('Native fixture authenticated prekey bootstrap');
  const packet = await sender.storage.transaction(async tx => {
    const crypto = outgoing(tx);
    await crypto.prepareSession(bundle);
    return crypto.encryptMessage(address, forward);
  });
  assert.equal(packet[0], api.CiphertextMessageType.PreKey);
  assert.deepEqual(await recipient.storage.transaction(tx => incoming(tx).decryptMessage(address, packet)), forward);

  const reverse = addressOf(recipient, sender);
  const replyText = Buffer.from('Native fixture established reverse Signal session');
  const reply = await recipient.storage.transaction(tx => incoming(tx).encryptMessage(reverse, replyText, { requireWhisper: true }));
  assert.equal(reply[0], api.CiphertextMessageType.Whisper);
  assert.deepEqual(await sender.storage.transaction(tx => outgoing(tx).decryptMessage(reverse, reply)), replyText);
}

async function seedPair({ party, peer, requestId, friendSinceMs, route, clock }) {
  const localProfileId = party.local.profileId;
  const peerProfileId = peer.local.profileId;
  const pairs = new FriendsPairStore({ storage: party.storage, localProfileId });
  assert.equal(await pairs.compareAndSetPair(localProfileId, peerProfileId, null, {
    peerRoot: peer.root.profileKey, peerTrust: 'tofu', pair: {
      localProfileId, peerProfileId, blocked: false, closedThroughMs: 0, revision: pairRevision, changedAtMs: friendSinceMs, friendSinceMs,
      requests: [{ requestId, requestDigest: newId(), senderProfileId: localProfileId, recipientProfileId: peerProfileId,
        issuedAtMs: friendSinceMs - 1, expiresAtMs: clock() + 60_000, status: 'accepted' }],
    },
  }), true);
  const selection = new FriendsRelaySelections({ storage: party.storage, localProfileId, clock });
  const selected = await selection.select({ localDeviceId: party.local.deviceId, peerProfileId, route,
    expectedRevision: 0, requireCurrent });
  assert.equal(selected.status, 'selected');
  assert.equal(selected.selection.revision, 1);
}

function lookupFixtureConsent(mailbox, commitment, signal) {
  return mailbox.lookupDirectConsent({ digest: commitment }, { signal, withSend(start) {
    signal.throwIfAborted();
    start();
  } });
}

async function seedConsent({ party, peer, peerPin, mailbox, consent, friendSinceMs, route, clock, signal, observed,
  revision = pairRevision }) {
  const { profileId: localProfileId, deviceId: localDeviceId } = party.local;
  const { profileId: peerProfileId, deviceId: peerDeviceId } = peer.local;
  const reply = observed ?? await lookupFixtureConsent(mailbox, consent.digest, signal);
  assert.equal(reply.active, true);
  assert.ok(reply.sendRevision > 0 && reply.receiveRevision > 0 && reply.expiresAtMs > clock());
  const admissions = new FriendsRelayAdmissions({ storage: party.storage, profileId: localProfileId, clock });
  const grant = await admissions.read({ relayId: route.relayId, deviceId: localDeviceId });
  assert.ok(grant.result);
  const job = { peerProfileId, localDeviceId, peerDeviceId, requestId: consent.requestId,
    requestDigest: newId(), acceptanceDigest: newId(), returnBinding: newId(),
    pairRevision: revision, friendSinceMs, expiresAtMs: reply.expiresAtMs, direction: 'outgoing', route, selectionRevision: 1 };
  const context = { localProfileId, ...job };
  const binding = acceptedConsentBinding(localProfileId, job);
  const active = { sendRevision: reply.sendRevision, receiveRevision: reply.receiveRevision,
    observedAtMs: clock(), expiresAtMs: reply.expiresAtMs };
  const authority = { grantId: grant.result.grantId, grantRevision: grant.revision,
    localRosterHead: party.expected.rosterHead, peerRosterHead: peer.expected.rosterHead };
  await party.storage.transaction(async tx => {
    assert.equal(await trackFriendsConsentFromTransaction(tx, { localProfileId, job, digest: consent.digest,
      routeExpiresAtMs: reply.expiresAtMs, nowMs: active.observedAtMs,
      direct: { context, binding, pin: peerPin, authority } }), true);
    assert.equal(await noteFriendsDirectRouteFromTransaction(tx, { localProfileId, digest: consent.digest, binding, ...active }), true);
  });
  return { digest: consent.digest, binding, context, ...active };
}

async function activatePersistentSiblingConsent({ api, fixture, sender, sibling, route, signal, openTLS, clock }) {
  const consent = fixture.peerSiblingConsent;
  const [canonicalRoute] = readPrivateContactCardRoutes([route]);
  assert.ok(canonicalRoute);
  assert.equal(consent?.deviceId, sibling.local.deviceId);
  const parties = [sender, sibling];
  const mailboxes = [];
  const proofs = new Map();
  try {
    for (const [party, name] of [[sender, 'sender'], [sibling, 'sibling']]) {
      const peer = party === sender ? sibling : sender;
      const selection = new FriendsRelaySelections({ storage: party.storage,
        localProfileId: party.local.profileId, clock });
      const slot = { localDeviceId: party.local.deviceId, peerProfileId: peer.local.profileId };
      const chosen = await selection.read(slot);
      if (!chosen?.route) {
        assert.equal((await selection.select({ ...slot, route: canonicalRoute, expectedRevision: chosen?.revision ?? 0,
          requireCurrent })).status, 'selected');
      }
      const raw = Buffer.from(fixture[name].deviceKey, 'base64');
      try {
        const key = createPrivateKey({ key: raw, type: 'pkcs8', format: 'der' });
        proofs.set(party, signFriendsSignalIdentityProof({ ...party.local,
          rosterHead: party.expected.rosterHead, signalPublicKey: party.signal.signalPublicKey,
          devicePrivateKey: key }));
      } finally { raw.fill(0); }
      const mailbox = await openRelayMailbox({ origin: canonicalRoute.origin, expected: party.expected,
        signal, openTLS, signChallenge: challenge => party.devices.signRelayChallenge({ ...challenge, clock }) });
      mailboxes.push(mailbox);
      await mailbox.publishSignalIdentity(proofs.get(party));
    }
    const snapshots = new Map();
    for (const [index, party] of parties.entries()) {
      const peer = party === sender ? sibling : sender;
      const pair = (await new FriendsPairStore({ storage: party.storage,
        localProfileId: party.local.profileId }).readPair(party.local.profileId, peer.local.profileId))?.pair;
      assert.equal(pair?.blocked, false);
      const pin = await fixturePin(api, party, peer, proofs.get(peer), clock);
      snapshots.set(party, await seedConsent({ party, peer, peerPin: pin, mailbox: mailboxes[index], consent,
        friendSinceMs: pair.friendSinceMs, revision: pair.revision, route: canonicalRoute, clock, signal }));
    }
    await exchangeFixturePreKeys({ api, sender, recipient: sibling,
      senderPin: await fixturePin(api, sibling, sender, proofs.get(sender), clock),
      recipientPin: await fixturePin(api, sender, sibling, proofs.get(sibling), clock), clock });
    return snapshots;
  } finally { for (const mailbox of mailboxes) mailbox.close(); }
}

async function deliverOriginalInteractiveRootsToSibling({ api, sender, sibling, route, consent, signal,
  openTLS, clock, interactiveLimits }) {
  const senderSnapshot = consent.get(sender), siblingSnapshot = consent.get(sibling);
  assert.ok(senderSnapshot && siblingSnapshot);
  const senderPolicy = permission => permission.localDeviceId === sender.local.deviceId &&
    permission.peerDeviceId === sibling.local.deviceId && permission.consentDigest === senderSnapshot.digest &&
    permission.route.relayId === route.relayId && permission.route.generationId === route.generationId;
  const siblingPolicy = permission => permission.localDeviceId === sibling.local.deviceId &&
      permission.peerDeviceId === sender.local.deviceId && permission.consentDigest === siblingSnapshot.digest &&
      permission.route.relayId === route.relayId && permission.route.generationId === route.generationId;
  const direct = (party, supportsPeer) => createNativeFriendsDirectMessaging({ api, devices: party.devices,
    consent: createFriendsNativeConsentProvider({ credentials: party.credentials, friendsIdentity: party.identity,
      now: clock, openTLS, trackRevocations: true }), clock, textTTL: 30_000,
    interactive: { ttl: 30_000, pageLimit: 8, limits: interactiveLimits, supportsPeer } });
  const sending = direct(sender, senderPolicy), receiving = direct(sibling, siblingPolicy);
  for (const [party, messaging] of [[sender, sending], [sibling, receiving]]) {
    await messaging.acceptedConsent.onActiveSnapshot({ snapshot: consent.get(party), storage: party.storage,
      leaseSignal: signal, requireCurrent });
  }
  const discovery = createDMInteractiveOutbox({ storage: sender.storage,
    profileId: sender.local.profileId, deviceId: sender.local.deviceId, now: clock,
    requireCurrent, limits: interactiveLimits, authorizePeer: () => null, resolveObject: () => null });
  const roots = [];
  for (const category of ['poll', 'checklist']) {
    const page = await sender.storage.transaction(tx => discovery.listLocalAuthoredSourcesFromTransaction(tx,
      { peerId: sibling.local.profileId, category }));
    const root = page.sources.find(item => item.source.body.event.type === `${category}.create`)?.source;
    assert.ok(root, `A must retain its original ${category} event`);
    roots.push(root);
  }
  const snap = senderSnapshot;
  const scope = nativeInteractiveScope({ context: snap.context,
    routeBinding: { digest: snap.digest, sendRevision: snap.sendRevision, receiveRevision: snap.receiveRevision } }, true);
  assert.ok(scope?.originAuthorization && scope.recipientAuthorization);
  const registrationId = await sender.storage.transaction(tx => readDMLocalSignalRegistration(tx, sender.local));
  const protectedRoute = (await listFriendsDirectRoutes({ storage: sender.storage,
    localProfileId: sender.local.profileId, nowMs: clock() }))
    .find(item => item.digest === senderSnapshot.digest && item.peerDeviceId === sibling.local.deviceId);
  assert.ok(protectedRoute?.direct?.pin);
  const publicKey = api.PublicKey.deserialize(Buffer.from(protectedRoute.direct.pin, 'base64url'));
  const delivery = sender.storage.delivery(createDMSignalBinding({ api, local: { ...sender.local, registrationId },
    peer: { ...sibling.local, publicKey } }));
  const outbox = createDMInteractiveOutbox({ storage: delivery, profileId: sender.local.profileId,
    deviceId: sender.local.deviceId, now: clock, requireCurrent, limits: interactiveLimits,
    authorizePeer: ({ address }) => address.recipientDeviceId === sibling.local.deviceId
      ? { originAuthorization: scope.originAuthorization, recipientAuthorization: scope.recipientAuthorization,
        allowDefinitionV2: true } : null, resolveObject: () => null });
  for (const source of roots) {
    assert.equal(source.originAuthorization, scope.originAuthorization);
    const address = addressOf(sender, sibling);
    assert.equal((await outbox.stage({ address, body: source.body, expiresAtMs: clock() + 25_000 })).status, 'staged');
  }
  const published = await processRelayInteractiveOutboxPage({ storage: sender.storage,
    outbox: sending.interactiveOutbox.openOutbox({ storage: sender.storage, ...sender.local,
      signal, requireCurrent }), local: sender.local, pageLimit: 8, signal, mayProceed: requireCurrent,
    shouldAttempt: address => address.recipientDeviceId === sibling.local.deviceId, now: clock,
    resolveRoute: (address, operationSignal) => sending.interactiveOutbox.resolveRoute(address, operationSignal,
      { storage: sender.storage, requireCurrent }) });
  assert.equal(published.accepted, 2, 'both original A roots must cross the persistent pinned Relay');
  const mailbox = await openRelayMailbox({ origin: route.origin, expected: sibling.expected, signal, openTLS,
    signChallenge: challenge => sibling.devices.signRelayChallenge({ ...challenge, clock }) });
  try {
    const received = await processRelayInboxPage({ inbox: mailbox, local: sibling.local, signal,
      mayProceed: requireCurrent, now: clock,
      resolvePeer: (address, operationSignal, fetchSignalIdentity, selected, envelopeId) =>
        receiving.inbox.resolvePeer({ address, envelopeId, route: { ...route, ...selected }, store: sibling.storage,
          signal: operationSignal, requireCurrent, fetchSignalIdentity }) });
    assert.equal(received.failed, 0);
    assert.equal(received.processed, 2, 'B2 must independently verify both original A Signal roots');
  } finally { mailbox.close(); }
  for (const source of roots) {
    const row = await sibling.storage.transaction(tx => tx.readConversationInteractiveItem({
      profileId: sibling.local.profileId, peerId: sender.local.profileId,
      messageId: source.scope.rootMessageId, direction: 'incoming', nowMs: clock() }));
    assert.equal(row?.text, source.body.definition.title);
  }
  const pair = await new FriendsPairStore({ storage: sibling.storage,
    localProfileId: sibling.local.profileId }).readPair(sibling.local.profileId, sender.local.profileId);
  const episodeId = acceptedFriendsEpisode(pair?.pair, sibling.local.profileId, sender.local.profileId);
  assert.ok(episodeId);
  const authorScope = { profileId: sibling.local.profileId, peerId: sender.local.profileId, episodeId };
  assert.equal(await sibling.storage.transaction(tx => readLifecycleAuthorsFromTransaction(tx, authorScope)), null,
    'two original interactive roots cannot synthesize A lifecycle authority');
  assert.ok(await sender.storage.transaction(tx => readLifecycleOriginFromTransaction(tx,
    { profileId: sibling.local.profileId, peerId: sender.local.profileId, episodeId })),
  'A must retain its own original signed lifecycle origin');
  const deadline = clock() + 12_000;
  let authors;
  do {
    await sending.acceptedConsent.refreshActiveRoutes({ storage: sender.storage,
      profileId: sender.local.profileId, leaseSignal: signal, signal, requireCurrent });
    const inbox = await openRelayMailbox({ origin: route.origin, expected: sibling.expected, signal, openTLS,
      signChallenge: challenge => sibling.devices.signRelayChallenge({ ...challenge, clock }) });
    try {
      await processRelayInboxPage({ inbox, local: sibling.local, signal, mayProceed: requireCurrent, now: clock,
        resolvePeer: (address, operationSignal, fetchSignalIdentity, selected, envelopeId) =>
          receiving.inbox.resolvePeer({ address, envelopeId, route: { ...route, ...selected }, store: sibling.storage,
            signal: operationSignal, requireCurrent, fetchSignalIdentity }) });
    } finally { inbox.close(); }
    authors = await sibling.storage.transaction(tx => readLifecycleAuthorsFromTransaction(tx, authorScope));
    if (authors) break;
    await delay(50, undefined, { signal });
  } while (clock() < deadline);
  assert.ok(authors?.authors?.some(author => author.deviceId === sender.local.deviceId),
    'A signed origin must cross the ordinary pinned Signal Relay before B2 imports B-authored events');
  return roots;
}

async function runNativeTextFanout({ api, fixture, sender, recipients, route: inputRoute, signal, openTLS, openNativeHistory, clock,
  interactiveLimits }) {
  const [route] = readPrivateContactCardRoutes([inputRoute]);
  const parties = [sender, ...recipients];
  const names = ['sender', 'recipient', 'sibling'];
  const snapshots = new Map(parties.map(party => [party, []]));
  const proofByParty = new Map();
  const setupMailboxes = [];
  const runtimes = new Map();
  const interactiveAddresses = new Map();
  const qualifyNotifications = process.env.PAWTALK_QUALIFY_FRIENDS_TOAST === '1';
  const qualifyTextMutation = process.env.PAWTALK_QUALIFY_TEXT_MUTATION === '1';
  const qualifySharedPins = process.env.PAWTALK_QUALIFY_SHARED_PINS === '1';
  const notificationOffers = [];
  let allowSiblingInteractive = false;
  let senderClockOffset = 0;
  let holdSenderRoute = false;
  let qualifyTextRetry = false;
  function readOutgoing(address) { return sender.storage.transaction(tx => tx.getOutgoing(address)); }
  async function readReceived(party, address) {
    return party.storage.transaction(tx => tx.getIncoming(address));
  }

  async function startHistory(party, receiveSibling = fixture.fanoutCollectSibling === true && party === recipients[1]) {
    const lease = new AbortController();
    const foreground = AbortSignal.any([signal, lease.signal]);
    const operationClock = party === sender ? () => clock() + senderClockOffset : clock;
    const consent = createFriendsNativeConsentProvider({ credentials: party.credentials, friendsIdentity: party.identity,
      now: clock, openTLS, trackRevocations: true });
    const interactive = fixture.fanoutInteractive ? { ttl: 30_000, pageLimit: 8, limits: interactiveLimits,
      supportsPeer(permission) {
        if (party === sender && permission.peerDeviceId === recipients[1].local.deviceId && !allowSiblingInteractive) return false;
        return snapshots.get(party).some(({ digest, context }) => digest === permission.consentDigest &&
          context.localProfileId === permission.localProfileId && context.localDeviceId === permission.localDeviceId &&
          context.peerProfileId === permission.peerProfileId && context.peerDeviceId === permission.peerDeviceId &&
          context.route.relayId === permission.route.relayId && context.route.generationId === permission.route.generationId);
      } } : undefined;
    const direct = createNativeFriendsDirectMessaging({ api, devices: party.devices, consent,
      textTTL: party === sender && qualifyTextRetry ? 7_000 : 45_000,
      requireCompleteTextRoster: true, enablePendingText: party === sender && fixture.fanoutCollectSibling === true,
      enableSiblingBootstrap: party === sender && fixture.fanoutCollectSibling === true,
      enableReadReceipts: fixture.fanoutReadReceipts === true && party !== recipients[1],
      enableSiblingReceiptRecovery: fixture.fanoutRecoverReceipt === true, clock: operationClock, interactive,
      ...(qualifyTextMutation && { textMutations: { supportsPeer: permission => {
        return permission.localProfileId === party.local.profileId && permission.localDeviceId === party.local.deviceId &&
          snapshots.get(party).some(({ context, digest }) => digest === permission.consentDigest &&
            context.peerProfileId === permission.peerProfileId && context.peerDeviceId === permission.peerDeviceId);
      } } }),
      ...(qualifySharedPins && { sharedPins: { supportsPeer: permission =>
        permission.localProfileId === party.local.profileId && permission.localDeviceId === party.local.deviceId &&
        snapshots.get(party).some(({ context, digest }) => digest === permission.consentDigest &&
          context.peerProfileId === permission.peerProfileId && context.peerDeviceId === permission.peerDeviceId) } }),
    });
    const messaging = receiveSibling ? { ...direct, openSiblingConsentReceiver: () =>
      createFriendsSiblingConsentReceiver({ api, identity: party.identity, devices: party.devices, rosters: party.rosters,
        consent, clock, openTLS }) } : party === sender ? { ...direct, outbox: { ...direct.outbox,
      resolveRoute: (...args) => holdSenderRoute ? null : direct.outbox.resolveRoute(...args) } } : direct;
    for (const snapshot of snapshots.get(party)) {
      await messaging.acceptedConsent.onActiveSnapshot({ snapshot, storage: party.storage, leaseSignal: foreground, requireCurrent });
    }
    const nativeOutbox = messaging.interactiveOutbox;
    const history = openNativeHistory(party, nativeOutbox && party === sender ? {
      ...messaging, interactiveOutbox: { ...nativeOutbox, async resolveRoute(address, ...options) {
        const selected = await nativeOutbox.resolveRoute(address, ...options);
        if (selected) interactiveAddresses.set(address.envelopeId, address);
        return selected;
      } },
    } : messaging, undefined, createFriendsRelayDiagnostics({ devices: party.devices, consent, clock: operationClock }), undefined,
      qualifyNotifications ? (target, policy) => notificationOffers.push({ target, policy }) : undefined);
    runtimes.set(party, { lease, history });
    const peer = party === sender ? recipients[0] : sender;
    assert.equal((await history.getRelationship({ peerId: peer.local.profileId })).relationship, 'friends');
    return history;
  }

  async function stopHistory(party) {
    const runtime = runtimes.get(party);
    if (!runtime) return;
    runtimes.delete(party);
    try { await runtime.history.close(); } finally { runtime.lease.abort(); }
  }

  async function runInteractiveFanout() {
    const title = 'One poll on both Friends devices';
    const to = { peerId: recipients[0].local.profileId };
    const from = { peerId: sender.local.profileId };
    const senderHistory = await startHistory(sender);
    const recipientHistories = await Promise.all(recipients.map(recipient => startHistory(recipient)));
    async function waitFor(read, description, timeoutMs = 9_000) {
      const deadline = Date.now() + timeoutMs;
      for (;;) {
        const result = await read();
        if (result) return result;
        if (Date.now() >= deadline) assert.fail(typeof description === 'function' ? await description() : description);
        await delay(50, undefined, { signal });
      }
    }
    const requireComposer = () => waitFor(async () => {
      const page = await senderHistory.conversation(to);
      return page.canCreateInteractive && page;
    }, 'the native interactive composer should be available');
    const sendPoll = page => senderHistory.createInteractiveMessage({ ...to, token: page.deliveryToken,
      operationId: '3'.repeat(32), creation: { kind: 'poll', title, options: ['Saturday', 'Sunday'], showInterim: true } });
    assert.deepEqual(await sendPoll(await requireComposer()), { status: 'unavailable' });
    assert.deepEqual((await senderHistory.conversation(to)).items, []);
    assert.equal(interactiveAddresses.size, 0, 'a capability denial for one device cannot deliver a partial event');
    allowSiblingInteractive = true;
    const created = await sendPoll(await requireComposer());
    assert.deepEqual(created, { status: 'queued' });
    const findPoll = (page, status) => page.items?.find(row => row.text === title && row.interactive?.status === status);
    const received = await Promise.all(recipientHistories.map(history => waitFor(async () =>
      findPoll(await history.conversation(from), 'open'), 'each device should see the open poll')));
    assert.deepEqual(received.map(row => row.interactive.options.map(option => option.label)),
      [['Saturday', 'Sunday'], ['Saturday', 'Sunday']]);
    async function settled(expected, previous = new Set()) {
      const pendingAddresses = () => [...interactiveAddresses.values()].filter(address => !previous.has(address.envelopeId));
      return waitFor(async () => {
        const addresses = pendingAddresses();
        if (addresses.length < expected) return undefined;
        assert.equal(addresses.length, expected);
        const packets = await Promise.all(addresses.map(readOutgoing));
        if (!packets.every(packet => packet?.receiptDigest)) return undefined;
        assert.deepEqual(addresses.map(address => address.recipientDeviceId).sort(),
          recipients.map(recipient => recipient.local.deviceId).sort());
        return addresses.map((address, index) => ({ recipientDeviceId: address.recipientDeviceId,
          envelopeId: address.envelopeId, ciphertextDigest: digest(packets[index].ciphertext), receiptDigest: packets[index].receiptDigest }));
      }, async () => {
        const addresses = pendingAddresses();
        const packets = await Promise.all(addresses.map(async address => ({
          settled: Boolean((await readOutgoing(address))?.receiptDigest),
          received: Boolean(await readReceived(recipients.find(recipient => recipient.local.deviceId === address.recipientDeviceId), address)),
        })));
        return 'expected two independent interactive receipts: ' + JSON.stringify({ previous: previous.size, packets });
      }, 15_000);
    }
    const rootReceipts = await settled(2);
    const page = await senderHistory.conversation(to);
    const authored = findPoll(page, 'open');
    assert.ok(authored?.interactive.canClose);
    assert.deepEqual(received.map(row => row.messageId), [authored.messageId, authored.messageId]);
    if (fixture.fanoutMultiDevice) {
      const cast = async (history, option) => {
        const view = await history.conversation(from);
        const poll = findPoll(view, 'open');
        assert.equal(poll?.messageId, authored.messageId);
        assert.equal(poll.interactive.canClose, undefined, 'a peer device must never close the author poll');
        return history.actOnInteractiveMessage({ ...from, direction: 'incoming', token: view.deliveryToken,
          messageId: poll.messageId, action: { kind: 'vote', choiceId: poll.interactive.options[option].id } });
      };
      assert.deepEqual(await cast(recipientHistories[0], 0), { status: 'queued' });
      await waitFor(async () => findPoll(await senderHistory.conversation(to), 'open')?.interactive?.tally?.votingProfiles === 1,
        'the first same-profile vote did not reach the author');
      assert.deepEqual(await cast(recipientHistories[1], 1), { status: 'queued' });
      await waitFor(async () => findPoll(await senderHistory.conversation(to), 'open')?.interactive?.tally?.conflictingProfiles === 1,
        'concurrent same-profile votes did not expose a conflict');
      // The first device has no sibling event head in its protected journal.
      // Its ordinary vote action cannot name that head as a predecessor.
      const firstView = await recipientHistories[0].conversation(from);
      assert.equal(findPoll(firstView, 'open')?.interactive?.own?.status, 'choice');
      assert.deepEqual(await cast(recipientHistories[0], 1), { status: 'queued' });
      await waitFor(async () => {
        const current = findPoll(await senderHistory.conversation(to), 'open')?.interactive;
        return current?.tally?.conflictingProfiles === 1 && current?.own === undefined;
      }, 'a vote without the sibling predecessor must not resolve the conflict');
      await Promise.all(parties.map(stopHistory));
      for (const party of parties) party.storage = party.open('open');
      const reopenedAuthor = await startHistory(sender);
      const reopened = findPoll(await reopenedAuthor.conversation(to), 'open');
      assert.equal(reopened?.interactive?.tally?.conflictingProfiles, 1,
        'the unresolved conflict must survive protected SQLCipher reopen');
      return { fanoutMessageId: authored.messageId, fanoutMultiDeviceConflict: true };
    }
    assert.deepEqual(await senderHistory.actOnInteractiveMessage({ ...to, direction: 'outgoing', token: page.deliveryToken,
      messageId: authored.messageId, action: { kind: 'close' } }), { status: 'queued' });
    const closeReceipts = await settled(2, new Set(rootReceipts.map(receipt => receipt.envelopeId)));
    await Promise.all(parties.map(stopHistory));
    for (const party of parties) party.storage = party.open('open');
    for (const [index, recipient] of recipients.entries()) {
      const history = await startHistory(recipient);
      const reopened = await history.conversation(from);
      const closed = findPoll(reopened, 'closed');
      assert.equal(closed?.messageId, received[index].messageId);
      assert.equal(reopened.items.filter(row => row.text === title).length, 1);
    }
    for (const receipt of [...rootReceipts, ...closeReceipts]) {
      const address = interactiveAddresses.get(receipt.envelopeId);
      const outgoing = await readOutgoing(address);
      assert.equal(outgoing.receiptDigest, receipt.receiptDigest);
      assert.equal(digest(outgoing.ciphertext), receipt.ciphertextDigest);
    }
    return { fanoutMessageId: authored.messageId, fanoutInteractiveReceipts: [rootReceipts, closeReceipts] };
  }

  async function collectSiblingConsent(sibling) {
    const expect = { peerId: sibling.local.profileId };
    const history = await startHistory(sender);
    const initial = await history.conversation(expect);
    assert.equal(initial.status, 'ready');
    const waiting = await history.sendConversation({ ...expect, token: initial.sendToken, text });
    assert.equal(waiting.status, 'queued');
    messageId = waiting.messageId;
    const queued = await history.conversation(expect);
    assert.equal(queued.status, 'ready');
    assert.deepEqual(queued.items.map(item => [item.messageId, item.text, item.deliveryStatus, item.waitingForDevices]),
      [[messageId, text, 'queued', true]]);
    assert.deepEqual(await listStagedOutgoingDMText({ storage: sender.storage, senderProfileId: sender.local.profileId,
      senderDeviceId: sender.local.deviceId, nowMs: clock() }), { items: [], nextCursor: null },
    'The visible waiting intent must not have any partially staged ciphertext');
    await stopHistory(sender);
    sender.storage = sender.open('open');

    const operation = new AbortController();
    const leaseSignal = AbortSignal.any([signal, operation.signal]);
    const senderConsent = createFriendsNativeConsentProvider({ credentials: sender.credentials, friendsIdentity: sender.identity,
      now: clock, openTLS, trackRevocations: true });
    const scope = { storage: sender.storage, profileId: sender.local.profileId, peerId: sibling.local.profileId,
      requireCurrent, signal: leaseSignal };
    const guard = { signal: leaseSignal, withSend(start) {
      leaseSignal.throwIfAborted();
      start();
    } };
    const [senderMailbox, primaryMailbox, siblingMailbox] = setupMailboxes;
    assert.ok(setupMailboxes.every(mailbox => mailbox.supportsSiblingConsent));
    try {
      const pending = await senderConsent.withTextRoster(scope, roster => sender.storage.transaction(tx =>
        readPendingSiblingConsentIntentsFromTransaction(tx, {
          localProfileId: scope.profileId, peerProfileId: scope.peerId, roster, nowMs: clock(),
        })));
      assert.equal(pending.length, 1);
      assert.equal(pending[0].peerDeviceId, sibling.local.deviceId);
      const { operationId } = pending[0];
      const request = createFriendsSiblingConsentRequestWorker({ consent: senderConsent, clock });
      const siblingConsent = createFriendsNativeConsentProvider({ credentials: sibling.credentials, friendsIdentity: sibling.identity,
        now: clock, openTLS, trackRevocations: true });
      const createReceiver = () => createFriendsSiblingConsentReceiver({ identity: sibling.identity, devices: sibling.devices,
        rosters: sibling.rosters, consent: siblingConsent, clock, openTLS });
      const receiver = createReceiver();
      const receiptScope = { storage: sibling.storage, profileId: sibling.local.profileId, peerId: sender.local.profileId,
        requireCurrent, signal: leaseSignal };
      const resumed = await startHistory(sender);
      let items;
      do {
        const listed = await receiver.list(receiptScope);
        assert.equal(listed.status, 'ready');
        ({ items } = listed);
        if (!items.length) await delay(100, undefined, { signal: leaseSignal });
      } while (!items.length);
      assert.equal(items.length, 1);
      assert.deepEqual(Object.keys(items[0]), ['token', 'peerDeviceId', 'expiresAtMs']);
      assert.equal(items[0].peerDeviceId, sender.local.deviceId);
      receiver.invalidate();
      assert.deepEqual(await receiver.accept({ ...receiptScope, token: items[0].token }), { status: 'unavailable' });
      const addressable = await receiver.list(receiptScope);
      assert.equal(addressable.status, 'ready');
      assert.equal(addressable.items.length, 1);
      assert.deepEqual(await primaryMailbox.listSiblingConsentRequests(guard), { items: [] });
      assert.deepEqual(await senderMailbox.listSiblingConsentRequests(guard), { items: [] });
      const { items: rawNotices } = await siblingMailbox.listSiblingConsentRequests(guard);
      assert.equal(rawNotices.length, 1);
      const [notice] = rawNotices;
      assert.equal(notice.attemptId, operationId);
      assert.equal(notice.peerProfileId, sender.local.profileId);
      assert.equal(notice.peerDeviceId, sender.local.deviceId);
      const accept = { attemptId: operationId, ticket: notice.ticket };
      await assert.rejects(() => primaryMailbox.acceptSiblingConsent(accept, guard), { code: 'DM_RELAY_MAILBOX_DENIED' });
      await assert.rejects(() => siblingMailbox.acceptSiblingConsent({ ...accept, ticket: newId() }, guard),
        { code: 'DM_RELAY_MAILBOX_DENIED' });
      const { token } = addressable.items[0];
      assert.deepEqual(await receiver.accept({ ...receiptScope, peerId: newId(), token }), { status: 'unavailable' });
      const accepted = await receiver.accept({ ...receiptScope, token });
      assert.equal(accepted.status, 'ready');
      assert.equal(accepted.attemptId, operationId);
      assert.equal(accepted.peerProfileId, sender.local.profileId);
      assert.equal(accepted.peerDeviceId, sender.local.deviceId);
      assert.equal(accepted.scope.localProfileId, sibling.local.profileId);
      assert.equal(accepted.scope.localDeviceId, sibling.local.deviceId);
      assert.equal(accepted.scope.authority.localRosterHead, sibling.expected.rosterHead);
      assert.equal(accepted.scope.authority.peerRosterHead, sender.expected.rosterHead);
      assert.deepEqual(accepted.scope.route, route);
      assert.deepEqual(await receiver.accept({ ...receiptScope, token }), { status: 'unavailable' });
      assert.deepEqual(await siblingMailbox.listSiblingConsentRequests(guard), { items: [] }, 'settled offers leave the relay inbox');
      await sibling.storage.close();
      sibling.storage = sibling.open('open');
      const recovered = createReceiver();
      const reopenedScope = { ...receiptScope, storage: sibling.storage };
      const recoveryList = await recovered.list(reopenedScope);
      assert.equal(recoveryList.status, 'ready');
      assert.equal(recoveryList.items.length, 1);
      assert.equal(recoveryList.items[0].authorized, true);
      assert.equal(recoveryList.items[0].peerDeviceId, sender.local.deviceId);
      const { expiresAtMs: recoveredUntil, ...recoveredOffer } = await recovered.accept({ ...reopenedScope, token: recoveryList.items[0].token });
      const { expiresAtMs: initialUntil, ...acceptedOffer } = accepted;
      assert.deepEqual(recoveredOffer, acceptedOffer);
      assert.ok(recoveredUntil >= initialUntil && recoveredUntil <= accepted.challengeExpiresAtMs);
      const offered = await request({ ...scope, operationId });
      assert.equal(offered.status, 'ready');
      assert.equal(offered.digest, accepted.digest);
      assert.equal(offered.peerProfileId, sibling.local.profileId);
      assert.equal(offered.peerDeviceId, sibling.local.deviceId);

      assert.deepEqual(await lookupFixtureConsent(siblingMailbox, offered.digest, leaseSignal), { active: false });
      const peerIdentity = (mailbox, peer) => mailbox.fetchConsentSignalIdentity({
        digest: offered.digest, peerProfileId: peer.local.profileId, peerDeviceId: peer.local.deviceId,
        peerRosterHead: peer.expected.rosterHead,
      }, guard);
      assert.ok(senderMailbox.supportsConsentSignalIdentity && siblingMailbox.supportsConsentSignalIdentity);
      await assert.rejects(() => peerIdentity(senderMailbox, sibling), { code: 'DM_RELAY_MAILBOX_DENIED' });
      await startHistory(sibling, true);
      let active;
      do {
        active = await lookupFixtureConsent(siblingMailbox, offered.digest, leaseSignal);
        if (!active.active) await delay(100, undefined, { signal: leaseSignal });
      } while (!active.active);
      assert.equal(active.sendRevision, 1);
      assert.equal(active.receiveRevision, 1);
      for (const [owner, peer, mailbox] of [[sender, sibling, senderMailbox], [sibling, sender, siblingMailbox]]) {
        const proof = await peerIdentity(mailbox, peer);
        assert.equal(await fixturePin(api, owner, peer, proof, clock), proofByParty.get(peer).signalPublicKey);
      }
      const siblingRoutes = await listFriendsDirectRoutes({ storage: sibling.storage,
        localProfileId: sibling.local.profileId, nowMs: clock() });
      assert.ok(siblingRoutes.every(item => item.direct.bootstrapRole === 'receiver'));
      const rollback = new Error('Discard test revocation probe');
      for (const [owner, peer, expected] of [[sender, sibling, 2], [sibling, sender, 1]]) {
        await assert.rejects(owner.storage.transaction(async tx => {
          const queued = await queueFriendsConsentRevocationsFromTransaction(tx, {
            localProfileId: owner.local.profileId, peerProfileId: peer.local.profileId, nowMs: clock(),
          });
          assert.equal(queued, expected);
          throw rollback;
        }), error => error === rollback);
      }
      const pendingText = await sender.storage.transaction(tx => listPendingFriendsTextFromTransaction(tx, {
        localProfileId: sender.local.profileId, localDeviceId: sender.local.deviceId,
      }));
      assert.deepEqual(pendingText.map(row => [row.messageId, row.text]), [[messageId, text]]);
      const waiting = await resumed.conversation(expect);
      assert.equal(waiting.status, 'ready');
      assert.deepEqual(waiting.items.map(item => [item.messageId, item.text, item.sentAtMs, item.deliveryStatus, item.waitingForDevices]),
        [[messageId, text, pendingText[0].createdAtMs, 'queued', true]]);
      return { deviceId: sibling.local.deviceId, requestId: operationId, digest: offered.digest };
    } finally {
      operation.abort();
      await stopHistory(sender);
      sender.storage = sender.open('open');
      if (runtimes.has(sibling)) {
        await stopHistory(sibling);
        sibling.storage = sibling.open('open');
      }
    }
  }

  async function waitForReceipt(party, address, history, advancePastExpiry, expected = [[messageId, text]]) {
    const deadline = Date.now() + 18_000;
    let saved;
    let outgoing;
    do {
      [saved, outgoing] = await Promise.all([readReceived(party, address), readOutgoing(address)]);
      if (saved && outgoing?.receiptDigest) break;
      if (saved && advancePastExpiry && !senderClockOffset) {
        senderClockOffset = advancePastExpiry + 1 - clock();
        assert.ok(senderClockOffset > 0, 'the first packet deadline is intentionally advanced');
        await runtimes.get(sender).history.resumeOutbox();
      }
      if (Date.now() >= deadline) {
        const records = await listFriendsDirectRoutes({ storage: party.storage, localProfileId: party.local.profileId, nowMs: clock() });
        assert.fail(`Relay receipt did not settle (incoming=${Boolean(saved)}, receipt=${Boolean(outgoing?.receiptDigest)}, routes=${records.map(row => row.direct.bootstrapRole ?? 'original').join(',')})`);
      }
      await delay(35, undefined, { signal });
    } while (true);
    assert.equal(saved.digest, digest(outgoing.ciphertext));
    assert.equal(outgoing.receiptDigest, digest(saved.receipt));
    assert.equal(saved.receipt[0], api.CiphertextMessageType.Whisper);
    const page = await history.conversation({ peerId: sender.local.profileId });
    assert.equal(page.status, 'ready');
    assert.deepEqual(page.items.map(item => [item.messageId, item.text]).sort(), [...expected].sort());
    return outgoing;
  }

  async function publishSiblingPreKey(recipient) {
    const fieldsInput = { api, storage: recipient.storage, ...recipient.local, route,
      authorityId: recipient.expected.rosterHead, rosterHead: recipient.expected.rosterHead,
      expiresAtMs: clock() + 30_000, nowMs: clock(), requireCurrent };
    const prepared = await prepareFriendsSignalPreKey(fieldsInput);
    assert.ok(prepared?.fields);
    const raw = Buffer.from(fixture.sibling.deviceKey, 'base64');
    let mailbox;
    try {
      mailbox = await openRelayMailbox({ origin: route.origin, expected: { ...recipient.expected, scopes: 2 }, signal, openTLS,
        signChallenge: challenge => recipient.devices.signRelayChallenge({ ...challenge, clock }) });
      const devicePrivateKey = createPrivateKey({ key: raw, type: 'pkcs8', format: 'der' });
      const proof = signFriendsSignalPreKeyProof({ devicePrivateKey, ...prepared.fields });
      await mailbox.publishSignalPreKey(proof);
      assert.equal(await markFriendsSignalPreKeyPublished({ ...fieldsInput, fields: prepared.fields }), true);
    } catch (cause) {
      throw new Error(mailbox ? 'Native sibling prekey publication failed' : 'Native sibling prekey publisher could not connect', { cause });
    } finally {
      raw.fill(0);
      mailbox?.close();
    }
  }

  async function runNativeAlternate() {
    const [previous, target] = recipients;
    const [old] = fixture.fanoutConsents;
    const retained = fixture.fanoutAlternateRetained;
    assert.equal(fixture.siblingAuthority.roster.record.devices.some(device => device.deviceId === previous.local.deviceId), retained);
    const friendSinceMs = clock() - 10;
    const oldSignal = previous.signal.signalPublicKey;
    assert.notEqual(target.signal.signalPublicKey, oldSignal);
    await seedPair({ party: sender, peer: previous, requestId: old.requestId, friendSinceMs, route, clock });
    await seedPair({ party: target, peer: sender, requestId: old.requestId, friendSinceMs, route, clock });
    const observe = (party, peer, proof) => party.rosters.observe({ localProfileId: party.local.profileId,
      pinnedRoot: peer.root.profileKey, nowMs: clock(), proof });
    assert.equal((await observe(sender, previous, fixture.recipientAuthority.roster)).decision, 'accepted');
    assert.equal((await observe(target, sender, fixture.senderAuthority.roster)).decision, 'accepted');

    function proofFor(party, name) {
      const raw = Buffer.from(fixture[name].deviceKey, 'base64');
      try {
        return signFriendsSignalIdentityProof({ ...party.local, rosterHead: party.expected.rosterHead,
          signalPublicKey: party.signal.signalPublicKey, devicePrivateKey: createPrivateKey({ key: raw, type: 'pkcs8', format: 'der' }) });
      } finally { raw.fill(0); }
    }
    const oldPin = await fixturePin(api, sender, previous, proofFor(previous, 'recipient'), clock);
    // Seed the protected observation from before the already committed signed
    // roster update. No old device session or Signal state is imported.
    await seedConsent({ party: sender, peer: previous, peerPin: oldPin, consent: old, friendSinceMs, route, clock, signal,
      observed: { active: true, sendRevision: 1, receiveRevision: 1, expiresAtMs: fixture.originalRouteExpiresAtMs } });
    for (const [party, name] of [[sender, 'sender'], [target, 'sibling']]) {
      const mailbox = await openRelayMailbox({ origin: route.origin, expected: party.expected, signal, openTLS,
        signChallenge: challenge => party.devices.signRelayChallenge({ ...challenge, clock }) });
      setupMailboxes.push(mailbox);
      await mailbox.publishSignalIdentity(proofFor(party, name));
    }
    assert.deepEqual(await lookupFixtureConsent(setupMailboxes[0], old.digest, signal), { active: false });
    await assert.rejects(() => lookupFixtureConsent(setupMailboxes[1], old.digest, signal), { code: 'DM_RELAY_MAILBOX_DENIED' });

    const makeConsent = party => createFriendsNativeConsentProvider({ credentials: party.credentials, friendsIdentity: party.identity,
      now: clock, openTLS, trackRevocations: true });
    const outgoing = createFriendsAlternateDeviceRequests({ consent: makeConsent(sender), api, clock });
    const incoming = createFriendsAlternateConsentReceiver({ consent: makeConsent(target), api, clock, openTLS,
      identity: target.identity, devices: target.devices, rosters: target.rosters });
    const send = { storage: sender.storage, profileId: sender.local.profileId, peerId: target.local.profileId,
      friendSinceMs, pairRevision, anchorDigest: old.digest, signal, requireCurrent };
    const receive = { storage: target.storage, profileId: target.local.profileId, peerId: sender.local.profileId, signal, requireCurrent };
    try {
      const offered = await outgoing.list(send);
      assert.deepEqual(offered?.deviceIds, [target.local.deviceId]);
      assert.equal(offered.authority.peerRosterHead, target.expected.rosterHead);
      assert.equal(await outgoing.request(send, { ...offered, deviceId: target.local.deviceId }), true);
      const listed = await incoming.list(receive);
      assert.equal(listed.status, 'ready');
      assert.equal(listed.items.length, 1);
      assert.deepEqual(await incoming.advance(receive), { committed: 0 });
      const accepted = await incoming.accept({ ...receive, token: listed.items[0].token });
      assert.equal(accepted.status, 'ready');
      assert.notEqual(accepted.digest, old.digest);
      assert.equal(accepted.localRosterHead, target.expected.rosterHead);
      assert.deepEqual(await lookupFixtureConsent(setupMailboxes[0], accepted.digest, signal), { active: false });
      assert.deepEqual(await incoming.advance(receive), { committed: 0 });
      assert.deepEqual(await lookupFixtureConsent(setupMailboxes[0], accepted.digest, signal), { active: false });
      assert.deepEqual(await outgoing.advance(send), { committed: 0 }, 'the ordinary pool is initially empty');
      assert.equal((await lookupFixtureConsent(setupMailboxes[0], accepted.digest, signal)).active, true);
      assert.deepEqual(await incoming.advance(receive), { committed: 1 });
      await publishSiblingPreKey(target);
      assert.deepEqual(await outgoing.advance(send), { committed: 1 });
      const senderRoutes = await listFriendsDirectRoutes({ storage: sender.storage, localProfileId: sender.local.profileId, nowMs: clock() });
      const current = senderRoutes.find(item => item.digest === accepted.digest);
      assert.equal(current.peerDeviceId, target.local.deviceId);
      assert.equal(current.direct.pin, target.signal.signalPublicKey);
      assert.notEqual(current.direct.pin, oldPin);
    } finally {
      incoming.invalidate();
    }
    for (const mailbox of setupMailboxes.splice(0)) mailbox.close();

    let history = await startHistory(sender, false);
    const { peerId } = send;
    const before = await history.conversation({ peerId });
    assert.equal(before.status, 'ready');
    let ordinaryId;
    let queued;
    if (retained) {
      const ordinary = await history.sendConversation({ peerId, token: before.sendToken, text: 'Wait for the original device' });
      assert.equal(ordinary.status, 'queued');
      ordinaryId = ordinary.messageId;
      const current = await history.conversation({ peerId });
      const beforeAddressed = await history.relayDiagnostics({ peerId, token: current.draftToken }, () => true);
      assert.equal(beforeAddressed.status, 'ready');
      assert.equal(beforeAddressed.currentRoute, route.origin);
      assert.equal(beforeAddressed.backupRoute, null);
      assert.equal(beforeAddressed.availability, 'reachable');
      assert.ok(Number.isSafeInteger(beforeAddressed.roundTripMs) && beforeAddressed.roundTripMs >= 0);
      assert.equal(beforeAddressed.pendingTexts, 1);
      assert.equal(beforeAddressed.preparedPackets, 0);
      assert.deepEqual(await history.saveConversationDraft({ peerId, token: current.draftToken, text }), { status: 'saved' });
      const targetChoice = await history.listAlternateSendTarget({ peerId, token: current.sendToken }, () => true);
      assert.equal(targetChoice.status, 'ready');
      queued = await history.sendAlternateText({ peerId, token: targetChoice.token, text }, () => true);
      assert.notEqual(queued.messageId, ordinaryId);
    } else {
      queued = await history.sendConversation({ peerId, token: before.sendToken, text });
    }
    assert.equal(queued.status, 'queued');
    messageId = queued.messageId;
    let packet;
    const stageTimeout = Date.now() + 10_000;
    while (!packet) {
      const page = await listStagedOutgoingDMText({ storage: sender.storage, senderProfileId: sender.local.profileId,
        senderDeviceId: sender.local.deviceId, nowMs: clock() });
      packet = page.items.find(item => item.messageId === messageId);
      if (!packet) {
        assert.ok(Date.now() < stageTimeout, 'explicit new route should stage while retired device is offline');
        await delay(35, undefined, { signal });
      }
    }
    assert.equal(packet.address.recipientDeviceId, target.local.deviceId);
    const staged = await readOutgoing(packet.address);
    assert.equal(staged.ciphertext[0], api.CiphertextMessageType.PreKey);
    assert.equal(staged.receiptDigest, null);

    await stopHistory(sender);
    sender.storage = sender.open('open');
    assert.deepEqual(await readOutgoing(packet.address), staged);
    history = await startHistory(sender, false);
    if (retained) {
      const reopened = await history.conversation({ peerId });
      assert.equal(reopened.draft, text, 'a lost UI acknowledgement leaves its original draft');
      const ordinaryRetry = await history.sendConversation({ peerId, token: reopened.sendToken, text });
      assert.equal(ordinaryRetry.status, 'recovered');
      assert.equal(ordinaryRetry.messageId, messageId, 'ordinary Send cannot duplicate the addressed copy');
      const targetChoice = await history.listAlternateSendTarget({ peerId, token: reopened.sendToken }, () => true);
      assert.equal(targetChoice.status, 'ready');
      const again = await history.sendAlternateText({ peerId, token: targetChoice.token, text }, () => true);
      assert.equal(again.status, 'queued');
      assert.equal(again.messageId, messageId, 'the cold retry must not prepare another message');
      assert.deepEqual(await history.saveConversationDraft({ peerId, token: reopened.draftToken, text: '' }), { status: 'saved' });
      assert.deepEqual(await readOutgoing(packet.address), staged);
      const duringAddressed = await history.relayDiagnostics({ peerId, token: reopened.draftToken }, () => true);
      assert.equal(duringAddressed.pendingTexts, 1);
      assert.equal(duringAddressed.preparedPackets, 1);
    }
    const targetHistory = await startHistory(target, false);
    const settled = await waitForReceipt(target, packet.address, targetHistory);
    assert.deepEqual(settled.ciphertext, staged.ciphertext);
    assert.equal((await history.conversation({ peerId })).items[0].deliveryStatus, 'device-delivered');
    await Promise.all([stopHistory(sender), stopHistory(target)]);
    sender.storage = sender.open('open');
    target.storage = target.open('open');
    const saved = await readReceived(target, packet.address);
    assert.equal(await readReceived(previous, { ...packet.address, recipientDeviceId: previous.local.deviceId }), null);
    assert.deepEqual(await readOutgoing(packet.address), settled);
    assert.equal(digest(saved.receipt), settled.receiptDigest);
    if (ordinaryId) {
      const pending = await sender.storage.transaction(tx => listPendingFriendsTextFromTransaction(tx, {
        localProfileId: sender.local.profileId, localDeviceId: sender.local.deviceId,
      }));
      assert.ok(pending.some(item => item.messageId === ordinaryId), 'the ordinary send remains pending after delivery to B2');
      const page = await listStagedOutgoingDMText({ storage: sender.storage, senderProfileId: sender.local.profileId,
        senderDeviceId: sender.local.deviceId, nowMs: clock() });
      assert.ok(!page.items.some(item => item.messageId === ordinaryId), 'the ordinary intent never enters the alternate route');
    }
    return { fanoutMessageId: messageId, fanoutReceipts: [{ recipientDeviceId: target.local.deviceId,
      envelopeId: packet.address.envelopeId, ciphertextDigest: saved.digest, receiptDigest: settled.receiptDigest }] };
  }

  let messageId;
  try {
    if (fixture.fanoutAlternate) return await runNativeAlternate();
    for (const [index, party] of parties.entries()) {
      const source = fixture[names[index]];
      const raw = Buffer.from(source.deviceKey, 'base64');
      try {
        const devicePrivateKey = createPrivateKey({ key: raw, type: 'pkcs8', format: 'der' });
        proofByParty.set(party, signFriendsSignalIdentityProof({ ...party.local, rosterHead: party.expected.rosterHead,
          signalPublicKey: party.signal.signalPublicKey, devicePrivateKey }));
      } finally {
        raw.fill(0);
      }
      const mailbox = await openRelayMailbox({ origin: route.origin, expected: party.expected, signal, openTLS,
        signChallenge: challenge => party.devices.signRelayChallenge({ ...challenge, clock }) });
      setupMailboxes.push(mailbox);
      await mailbox.publishSignalIdentity(proofByParty.get(party));
    }

    const friendSinceMs = clock() - 10;
    for (const [index, recipient] of recipients.entries()) {
      let authorization = fixture.fanoutConsents.find(item => item.deviceId === recipient.local.deviceId);
      const collect = fixture.fanoutCollectSibling === true && index === 1;
      assert.equal(Boolean(authorization), !collect);
      const relationshipRequestId = collect ? fixture.fanoutConsents[0].requestId : authorization.requestId;
      if (index === 0) await seedPair({ party: sender, peer: recipient, requestId: relationshipRequestId, friendSinceMs, route, clock });
      await seedPair({ party: recipient, peer: sender, requestId: relationshipRequestId, friendSinceMs, route, clock });
      const observe = (party, peer, proof) => party.rosters.observe({ localProfileId: party.local.profileId,
        pinnedRoot: peer.root.profileKey, nowMs: clock(), proof });
      if (index === 0) assert.equal((await observe(sender, recipient, fixture.recipientAuthority.roster)).decision, 'accepted');
      assert.equal((await observe(recipient, sender, fixture.senderAuthority.roster)).decision, 'accepted');
      const senderPin = await fixturePin(api, recipient, sender, proofByParty.get(sender), clock);
      const recipientPin = await fixturePin(api, sender, recipient, proofByParty.get(recipient), clock);
      if (collect) {
        authorization = await collectSiblingConsent(recipient);
        const consent = createFriendsNativeConsentProvider({ credentials: sender.credentials, friendsIdentity: sender.identity,
          now: clock, openTLS, trackRevocations: true });
        const claim = createFriendsSiblingSignalClaim({ api, consent, clock });
        const input = { storage: sender.storage, profileId: sender.local.profileId, peerId: recipient.local.profileId,
          operationId: authorization.requestId, signal, requireCurrent };
        assert.deepEqual(await claim(input, () => assert.fail('an empty pool must keep waiting')), { status: 'waiting-for-prekeys' });
        await publishSiblingPreKey(recipient);
      }
      const otherMailbox = setupMailboxes[index === 0 ? 2 : 1];
      await assert.rejects(() => lookupFixtureConsent(otherMailbox, authorization.digest, signal), { code: 'DM_RELAY_MAILBOX_DENIED' });
      if (collect) continue;
      await exchangeFixturePreKeys({ api, sender, recipient, senderPin, recipientPin, clock });
      snapshots.get(sender).push(await seedConsent({ party: sender, peer: recipient, peerPin: recipientPin,
        mailbox: setupMailboxes[0], consent: authorization, friendSinceMs, route, clock, signal }));
      snapshots.get(recipient).push(await seedConsent({ party: recipient, peer: sender, peerPin: senderPin,
        mailbox: setupMailboxes[index + 1], consent: authorization, friendSinceMs, route, clock, signal }));
    }
    for (const mailbox of setupMailboxes.splice(0)) mailbox.close();

    if (fixture.fanoutInteractive) return await runInteractiveFanout();

    let history = await startHistory(sender);
    const peerId = recipients[0].local.profileId;
    const before = await history.conversation({ peerId });
    assert.equal(before.status, 'ready');
    if (!fixture.fanoutCollectSibling) {
      assert.deepEqual(before.items, []);
      const queued = await history.sendConversation({ peerId, token: before.sendToken, text });
      assert.equal(queued.status, 'queued');
      messageId = queued.messageId;
    }
    let items;
    let nextCursor;
    const stageDeadline = Date.now() + 14_000;
    do {
      ({ items, nextCursor } = await listStagedOutgoingDMText({ storage: sender.storage,
        senderProfileId: sender.local.profileId, senderDeviceId: sender.local.deviceId, nowMs: clock() }));
      if (!fixture.fanoutCollectSibling || items.length === 2) break;
      if (Date.now() >= stageDeadline) {
        const records = await listFriendsDirectRoutes({ storage: sender.storage, localProfileId: sender.local.profileId, nowMs: clock() });
        assert.fail(`Queued fanout did not stage (packets=${items.length}, routes=${records.map(row => row.direct.bootstrapRole ?? 'original').join(',')})`);
      }
      await delay(50, undefined, { signal });
    } while (true);
    assert.equal(nextCursor, null);
    assert.equal(items.length, 2);
    assert.ok(items.every(item => item.messageId === messageId));
    assert.deepEqual(await sender.storage.transaction(tx => listPendingFriendsTextFromTransaction(tx, {
      localProfileId: sender.local.profileId, localDeviceId: sender.local.deviceId,
    })), []);
    const addresses = recipients.map(recipient => {
      const addressed = items.find(item => item.address.recipientDeviceId === recipient.local.deviceId);
      assert.ok(addressed);
      return addressed.address;
    });
    assert.equal(new Set(addresses.map(address => address.envelopeId)).size, 2);
    const initialPackets = await Promise.all(addresses.map(readOutgoing));
    for (const [index, packet] of initialPackets.entries()) {
      assert.equal(packet.receiptDigest, null);
      const type = fixture.fanoutCollectSibling && index === 1 ? 'PreKey' : 'Whisper';
      assert.equal(packet.ciphertext[0], api.CiphertextMessageType[type]);
    }
    assert.notEqual(digest(initialPackets[0].ciphertext), digest(initialPackets[1].ciphertext));

    const [first, second] = recipients;
    if (qualifyNotifications) {
      await first.storage.transaction(tx => writeNotificationPreferences(tx, { profileId: first.local.profileId,
        peerId: null, mode: 'silent', preview: 'full', mute: 'keep', nowMs: clock() }));
      await second.storage.transaction(tx => writeNotificationPreferences(tx, { profileId: second.local.profileId,
        peerId: sender.local.profileId, mode: 'off', preview: 'inherit', mute: 'keep', nowMs: clock() }));
    }
    const firstHistory = await startHistory(first);
    const firstDelivered = await waitForReceipt(first, addresses[0], firstHistory);
    assert.equal((await readOutgoing(addresses[1])).receiptDigest, null, 'the untouched sibling has no device receipt');
    const delivered = await history.conversation({ peerId });
    assert.equal(delivered.items.length, 1);
    assert.equal(delivered.items[0].messageId, messageId);
    assert.equal(delivered.items[0].deliveryStatus, 'device-delivered');
    if (qualifyNotifications) {
      const deadline = Date.now() + 3000;
      while (!notificationOffers.length && Date.now() < deadline) await delay(25, undefined, { signal });
      assert.equal(notificationOffers.length, 1);
      const { friendSinceMs, pairRevision: notificationPairRevision } = notificationOffers[0].target;
      assert.ok(Number.isSafeInteger(friendSinceMs) && friendSinceMs > 0);
      assert.equal(notificationPairRevision, pairRevision);
      const target = { profileId: first.local.profileId, peerId: sender.local.profileId, messageId,
        friendSinceMs, pairRevision: notificationPairRevision };
      assert.deepEqual(notificationOffers, [{ target, policy: { silent: true } }]);
      assert.deepEqual(await firstHistory.readNotificationTarget(target), { silent: true });
      assert.deepEqual(await firstHistory.readNotificationTarget(target, true), { silent: true, canMarkRead: true });
      assert.equal(await firstHistory.readNotificationTarget({ ...target, profileId: sender.local.profileId }), null);
      assert.equal(await firstHistory.readNotificationTarget({ ...target, pairRevision: notificationPairRevision + 1 }), null);
      assert.equal(await firstHistory.markNotificationRead({ ...target, pairRevision: notificationPairRevision + 1 }, requireCurrent), false);
      assert.equal(await firstHistory.markNotificationRead(target, () => false), false);
      assert.deepEqual(await firstHistory.readNotificationTarget(target, true), { silent: true, canMarkRead: true });
      assert.equal(await firstHistory.markNotificationRead(target, requireCurrent), true);
      assert.equal(await firstHistory.markNotificationRead(target, requireCurrent), false);
      assert.equal(await firstHistory.readNotificationTarget(target), null);
    }

    let fanoutReadReceipt;
    if (fixture.fanoutReadReceipts === true) {
      const firstPage = await firstHistory.conversation({ peerId: sender.local.profileId });
      assert.match(firstPage.readToken, /^[a-f0-9]{32}$/);
      assert.deepEqual(await firstHistory.markConversationRead(firstPage.readToken), { status: 'marked' });
      const evidence = { messageId, ciphertextDigest: digest(firstDelivered.ciphertext) };
      const readAddress = dmReadReceiptAddress(addresses[0], evidence);
      const deadline = Date.now() + 17_000;
      for (;;) {
        const accepted = await sender.storage.transaction(tx => readDMReadReceiptEvidenceFromTransaction(tx, addresses[0]));
        if (accepted) {
          assert.deepEqual(accepted, evidence);
          const record = await sender.storage.transaction(tx => readDMReadReceiptRecord(tx, readAddress));
          assert.ok(Buffer.isBuffer(record));
          fanoutReadReceipt = { envelopeId: readAddress.envelopeId, digest: record.toString('hex', 1, 33) };
          record.fill(0);
          break;
        }
        if (Date.now() >= deadline) assert.fail('The active pair did not exchange a native read control');
        await delay(45, undefined, { signal });
      }
      assert.equal((await history.conversation({ peerId })).items[0].deliveryStatus, 'read');
    }

    await Promise.all([stopHistory(sender), stopHistory(first), second.storage.close()]);
    for (const party of parties) party.storage = party.open('open');
    assert.deepEqual(await readOutgoing(addresses[0]), firstDelivered);
    assert.equal((await readOutgoing(addresses[1])).receiptDigest, null);
    history = await startHistory(sender);
    const secondHistory = await startHistory(second);
    const secondExpiry = fixture.fanoutRecoverReceipt && items.find(item => item.address.recipientDeviceId === second.local.deviceId).expiresAtMs;
    if (fixture.fanoutRecoverReceipt) assert.ok(secondExpiry > clock());
    const secondDelivered = await waitForReceipt(second, addresses[1], secondHistory, secondExpiry);
    assert.notEqual(firstDelivered.receiptDigest, secondDelivered.receiptDigest);
    if (qualifyNotifications) {
      assert.equal(await secondHistory.readNotificationTarget({ profileId: second.local.profileId,
        peerId: sender.local.profileId, messageId, friendSinceMs, pairRevision }), null);
      assert.equal(notificationOffers.length, 1, 'a muted conversation did not offer a Windows notification');
    }
    if (fixture.fanoutReadReceipts === true) {
      assert.equal((await history.conversation({ peerId })).items[0].deliveryStatus, 'read');
      const secondPage = await secondHistory.conversation({ peerId: sender.local.profileId });
      assert.deepEqual(await secondHistory.markConversationRead(secondPage.readToken), { status: 'marked' });
      assert.equal(await sender.storage.transaction(tx => readDMReadReceiptEvidenceFromTransaction(tx, addresses[1])), null);
    }
    if (qualifySharedPins) {
      const firstHistory = await startHistory(first);
      async function expectPin(service, peerId, direction, pinned) {
        const page = await service.conversation({ peerId });
        assert.equal(page.canSharePins, true);
        const request = { peerId, token: page.deliveryToken, messages: [{ messageId, direction }] };
        assert.deepEqual(await service.readSharedPins(request, requireCurrent), {
          status: 'ready', items: [{ messageId, direction, pinned }],
        });
        assert.deepEqual(await service.readSharedPins(request, () => false), { status: 'locked' });
        return { peerId, token: page.deliveryToken, messageId, direction };
      }
      async function queuedAddresses(party) {
        const { profileId: senderProfileId, deviceId: senderDeviceId } = party.local;
        const raw = await party.storage.transaction(tx => tx.getState('dm-outgoing-text-queue', `${senderProfileId}.${senderDeviceId}`));
        if (raw === null) return [];
        assert.ok(raw[0] === 1 && (raw.length - 1) % 96 === 0);
        const result = [];
        for (let offset = 1; offset < raw.length; offset += 96) result.push({ senderProfileId, senderDeviceId,
          recipientProfileId: raw.toString('hex', offset, offset + 32), recipientDeviceId: raw.toString('hex', offset + 32, offset + 64),
          envelopeId: raw.toString('hex', offset + 64, offset + 96) });
        return result;
      }
      async function publish(actor, service, targets, request, pinned) {
        const known = new Set((await queuedAddresses(actor)).map(address => address.envelopeId));
        assert.equal((await service.setSharedPin({ ...request, pinned }, () => false)).status, 'locked');
        assert.equal((await service.setSharedPin({ ...request, pinned }, requireCurrent)).status, 'queued');
        assert.equal((await service.setSharedPin({ ...request, pinned }, requireCurrent)).status, 'unchanged');
        const copies = (await queuedAddresses(actor)).filter(address => !known.has(address.envelopeId));
        assert.equal(copies.length, targets.length);
        return Promise.all(targets.map(async target => {
          const copy = copies.find(address => address.recipientDeviceId === target.local.deviceId);
          assert.ok(copy);
          const deadline = Date.now() + 14_000;
          for (;;) {
            const packet = await actor.storage.transaction(tx => tx.getOutgoing(copy));
            const saved = await target.storage.transaction(tx => readDMSharedPinReceipt(tx, copy));
            if (saved && packet.receiptDigest) {
              assert.equal(saved.toString('hex', 0, 32), digest(packet.ciphertext));
              assert.equal(digest(saved.subarray(64)), packet.receiptDigest);
              return { recipientDeviceId: target.local.deviceId, envelopeId: copy.envelopeId,
                ciphertextDigest: digest(packet.ciphertext), receiptDigest: packet.receiptDigest };
            }
            if (Date.now() >= deadline) assert.fail('Shared pin receipt did not settle for the exact authorized remote device');
            await delay(45, undefined, { signal });
          }
        }));
      }
      const ownerRequest = await expectPin(history, peerId, 'outgoing', false);
      const sharedPinReceipts = await publish(sender, history, recipients, ownerRequest, true);
      const peerRequest = await expectPin(firstHistory, sender.local.profileId, 'incoming', true);
      const siblingRequest = await expectPin(secondHistory, sender.local.profileId, 'incoming', true);
      await first.storage.transaction(async tx => {
        // Fill later local history without creating Relay packets. The actual
        // earlier pinned text arrived through the authenticated fanout above.
        for (let index = 0; index < 101; index++) {
          await tx.saveIncoming(addressOf(sender, first), { messageId: newId(), text: 'Later timeline fixture row ' + index,
            digest: newId(), receipt: Buffer.of(1) });
        }
      });
      const selection = { peerId: peerRequest.peerId, token: peerRequest.token, cursor: null };
      const sparse = await firstHistory.listSharedPins(selection, requireCurrent);
      assert.equal(sparse.status, 'ready');
      assert.deepEqual(sparse.items, []);
      assert.match(sparse.nextCursor, /^[a-f0-9]{32}$/);
      assert.deepEqual(await secondHistory.listSharedPins({ peerId: siblingRequest.peerId, token: siblingRequest.token,
        cursor: sparse.nextCursor }, requireCurrent), { status: 'invalid-request' });
      const older = { ...selection, cursor: sparse.nextCursor };
      assert.deepEqual(await firstHistory.listSharedPins(older, () => false), { status: 'locked' });
      assert.deepEqual(await firstHistory.listSharedPins(older, requireCurrent), { status: 'ready',
        items: [{ messageId, direction: 'incoming', text }], nextCursor: null });
      const [sharedUnpinReceipt] = await publish(first, firstHistory, [sender], peerRequest, false);
      await expectPin(history, peerId, 'outgoing', false);
      await expectPin(firstHistory, sender.local.profileId, 'incoming', false);
      // The writer's second device is outside the peer-addressed route.
      await expectPin(secondHistory, sender.local.profileId, 'incoming', true);
      await Promise.all(parties.map(party => stopHistory(party)));
      for (const party of parties) party.storage = party.open('open');
      await expectPin(await startHistory(sender), peerId, 'outgoing', false);
      await expectPin(await startHistory(first), sender.local.profileId, 'incoming', false);
      const fanoutReceipts = [firstDelivered, secondDelivered].map((saved, index) => ({
        recipientDeviceId: addresses[index].recipientDeviceId, envelopeId: addresses[index].envelopeId,
        ciphertextDigest: digest(saved.ciphertext), receiptDigest: saved.receiptDigest,
      }));
      return { fanoutMessageId: messageId, fanoutReceipts, sharedPinReceipts, sharedUnpinReceipt };
    }
    if (qualifyTextMutation) {
      const peerHistory = [await startHistory(first), secondHistory];
      const ownerPage = await history.conversation({ peerId });
      assert.equal(ownerPage.canMutateText, true);
      assert.equal(ownerPage.items[0].canMutateText, true);
      const nonAuthor = await peerHistory[0].conversation({ peerId: sender.local.profileId });
      assert.equal((await peerHistory[0].mutateText({ peerId: sender.local.profileId, token: nonAuthor.deliveryToken,
        messageId, action: 'delete' }, requireCurrent)).status, 'unavailable');

      const request = { peerId, token: ownerPage.deliveryToken, messageId };
      const allReceipts = [];
      async function queuedAddresses() {
        const { profileId: senderProfileId, deviceId: senderDeviceId } = sender.local;
        const raw = await sender.storage.transaction(tx => tx.getState('dm-outgoing-text-queue', `${senderProfileId}.${senderDeviceId}`));
        assert.ok(raw && raw[0] === 1 && (raw.length - 1) % 96 === 0);
        const addresses = [];
        for (let offset = 1; offset < raw.length; offset += 96) addresses.push({ senderProfileId, senderDeviceId,
          recipientProfileId: raw.toString('hex', offset, offset + 32), recipientDeviceId: raw.toString('hex', offset + 32, offset + 64),
          envelopeId: raw.toString('hex', offset + 64, offset + 96) });
        return addresses;
      }
      for (const change of [{ action: 'edit', text: 'Edited once on both recipient devices' }, { action: 'delete' }]) {
        const headBefore = await sender.storage.transaction(tx => tx.readConversationTextMutationHead({ profileId: sender.local.profileId, peerId }));
        const known = new Set((await queuedAddresses()).map(address => address.envelopeId));
        assert.equal((await history.mutateText({ ...request, ...change }, () => false)).status, 'locked');
        assert.equal((await history.mutateText({ ...request, ...change }, requireCurrent)).status, 'queued');
        const mutationAddresses = (await queuedAddresses()).filter(address => !known.has(address.envelopeId));
        assert.equal(mutationAddresses.length, 2);
        const receipts = await Promise.all(recipients.map(async (recipient, index) => {
          const mutationAddress = mutationAddresses.find(address => address.recipientDeviceId === recipient.local.deviceId);
          assert.ok(mutationAddress);
          const deadline = Date.now() + 14_000;
          for (;;) {
            const packet = await readOutgoing(mutationAddress);
            const saved = await recipient.storage.transaction(tx => readDMTextMutationReceipt(tx, mutationAddress));
            if (saved && packet.receiptDigest) {
              assert.equal(saved.toString('hex', 0, 32), digest(packet.ciphertext));
              assert.equal(digest(saved.subarray(64)), packet.receiptDigest);
              const receivedPage = await peerHistory[index].conversation({ peerId: sender.local.profileId });
              assert.equal(receivedPage.status, 'ready');
              if (change.action === 'edit') {
                assert.equal(receivedPage.items[0].text, change.text);
                assert.equal(receivedPage.items[0].edited, true);
              } else assert.deepEqual(receivedPage.items, []);
              return { recipientDeviceId: recipient.local.deviceId, envelopeId: mutationAddress.envelopeId,
                ciphertextDigest: digest(packet.ciphertext), receiptDigest: packet.receiptDigest };
            }
            if (Date.now() >= deadline) {
              const accepted = await sender.storage.transaction(tx => tx.getState('dm-outgoing-relay-accepted', outgoingAcceptanceKey(mutationAddress)));
              assert.fail('The authenticated text mutation receipt did not settle (' + change.action + ' copy ' + index +
                ', Relay accepted=' + Boolean(accepted) + ', incoming committed=' + Boolean(saved) + ')');
            }
            await delay(45, undefined, { signal });
          }
        }));
        const output = await sender.storage.transaction(tx => tx.readConversationTextMutationUpdates({ profileId: sender.local.profileId,
          peerId, after: headBefore, nowMs: clock() }));
        if (change.action === 'edit') assert.equal(output.items[0].text, change.text);
        else assert.deepEqual(output.removed, [{ messageId, direction: 'outgoing' }]);
        allReceipts.push(receipts);
      }
      const fanoutReceipts = [firstDelivered, secondDelivered].map((saved, index) => ({
        recipientDeviceId: addresses[index].recipientDeviceId, envelopeId: addresses[index].envelopeId,
        ciphertextDigest: digest(saved.ciphertext), receiptDigest: saved.receiptDigest,
      }));
      return { fanoutMessageId: messageId, fanoutReceipts, textMutationReceipts: allReceipts };
    }
    await Promise.all([stopHistory(sender), stopHistory(second), first.storage.close()]);
    for (const party of parties) party.storage = party.open('open');
    if (fixture.fanoutCollectSibling) {
      const pinned = await fixturePin(api, sender, second, proofByParty.get(second), clock);
      const bind = createDMSignalBinding({ api, local: sender.local, peer: { ...second.local,
        publicKey: api.PublicKey.deserialize(Buffer.from(pinned, 'base64url')) } });
      const rollback = new Error('Discard next-message fixture probe');
      await assert.rejects(sender.storage.transaction(async tx => {
        const next = await bind(tx).encryptMessage(addressOf(sender, second), Buffer.from('Signal session after device receipt'),
          { requireWhisper: true });
        assert.equal(next[0], api.CiphertextMessageType.Whisper);
        throw rollback;
      }), error => error === rollback);
    }

    const transfers = await Promise.all(addresses.map(async (address, index) => {
      const [persisted, received] = await Promise.all([readOutgoing(address), readReceived(recipients[index], address)]);
      assert.deepEqual(persisted.ciphertext, initialPackets[index].ciphertext);
      assert.equal(received.digest, digest(persisted.ciphertext));
      assert.equal(persisted.receiptDigest, digest(received.receipt));
      return { recipientDeviceId: address.recipientDeviceId, envelopeId: address.envelopeId,
        ciphertextDigest: received.digest, receiptDigest: persisted.receiptDigest };
    }));
    if (process.env.PAWTALK_QUALIFY_TEXT_RETRY === '1' && !fixture.fanoutCollectSibling && !fixture.fanoutReadReceipts) {
      qualifyTextRetry = true;
      holdSenderRoute = true;
      history = await startHistory(sender);
      const before = await history.conversation({ peerId });
      const retryText = 'Protected history retains expired text after reopening';
      const queued = await history.sendConversation({ peerId, token: before.sendToken, text: retryText });
      assert.equal(queued.status, 'queued');
      const list = async () => (await listStagedOutgoingDMText({ storage: sender.storage,
        senderProfileId: sender.local.profileId, senderDeviceId: sender.local.deviceId, nowMs: clock() + senderClockOffset,
      })).items.filter(item => item.messageId === queued.messageId);
      const original = await list();
      assert.equal(original.length, 2);
      assert.deepEqual(await Promise.all(original.map(({ address }) => readReceived(recipients.find(party =>
        party.local.deviceId === address.recipientDeviceId), address))), [null, null]);
      const originalPackets = await Promise.all(original.map(({ address }) => readOutgoing(address)));
      await stopHistory(sender);
      sender.storage = sender.open('open');
      await delay(Math.max(0, Math.max(...original.map(item => item.expiresAtMs)) + 1 - clock()), undefined, { signal });
      qualifyTextRetry = false;
      history = await startHistory(sender);
      const expired = await history.conversation({ peerId });
      assert.equal(expired.items.find(row => row.messageId === messageId).deliveryStatus, 'device-delivered');
      const retryCandidate = expired.items.find(row => row.messageId === queued.messageId);
      assert.equal(retryCandidate.text, retryText);
      assert.equal(retryCandidate.deliveryStatus, 'expired');
      assert.equal(retryCandidate.canRetryText, true);
      assert.deepEqual(await list(), [], 'expiry alone does not stage a new packet');
      const request = { peerId, token: expired.deliveryToken, messageId: queued.messageId };
      assert.equal((await history.retryText({ ...request, messageId }, requireCurrent)).status, 'unavailable');
      assert.equal((await history.retryText(request, () => false)).status, 'locked');
      assert.equal((await history.retryText(request, requireCurrent)).status, 'queued');
      assert.equal((await history.retryText(request, requireCurrent)).status, 'unavailable');
      const fresh = await list();
      assert.equal(fresh.length, 2);
      assert.ok(fresh.every(({ address }) => original.every(item => item.address.envelopeId !== address.envelopeId)));
      assert.deepEqual(await Promise.all(original.map(({ address }) => readOutgoing(address))), originalPackets);
      holdSenderRoute = false;
      await history.resumeOutbox();
      const retryReceipts = await Promise.all(recipients.map(async recipient => {
        const receiver = await startHistory(recipient);
        const copy = fresh.find(item => item.address.recipientDeviceId === recipient.local.deviceId);
        const delivered = await waitForReceipt(recipient, copy.address, receiver, undefined, [[messageId, text], [queued.messageId, retryText]]);
        const page = await receiver.conversation({ peerId: sender.local.profileId });
        assert.equal(page.items.filter(item => item.messageId === queued.messageId && item.text === retryText).length, 1);
        return { recipientDeviceId: recipient.local.deviceId, envelopeId: copy.address.envelopeId,
          ciphertextDigest: digest(delivered.ciphertext), receiptDigest: delivered.receiptDigest };
      }));
      const after = await history.conversation({ peerId });
      assert.equal(after.items.filter(row => row.messageId === queued.messageId && row.deliveryStatus === 'device-delivered').length, 1);
      return { fanoutMessageId: messageId, fanoutReceipts: transfers, textRetryReceipts: retryReceipts };
    }
    return { fanoutMessageId: messageId, fanoutReceipts: transfers, ...(fanoutReadReceipt && { fanoutReadReceipt }),
      ...(qualifyNotifications && { notificationPolicyQualified: true }) };
  } finally {
    for (const mailbox of setupMailboxes) mailbox.close();
    await Promise.allSettled(parties.map(stopHistory));
  }
}

module.exports = process.env.PAWTALK_TEST_FANOUT_ROLE
  ? { runNativeTextFanout, exchangeFixturePreKeys, seedPair, seedConsent, fixturePin }
  : { runNativeTextFanout, exchangeFixturePreKeys, activatePersistentSiblingConsent,
    deliverOriginalInteractiveRootsToSibling };
