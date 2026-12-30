'use strict';

// Opt-in native Windows Electron qualification driven by disposable Go TLS.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createInterface } = require('node:readline');
const { createHash, randomBytes } = require('node:crypto');
const { existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } = require('node:fs');
const { setTimeout: delay } = require('node:timers/promises');
const path = require('node:path');
const { app, nativeImage, safeStorage } = require('electron');
const { CredentialStore } = require('../electron/credentials.cjs');
const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
const { processRelayOutboxPage, processRelayInboxPage } = require('../electron/dm-relay-delivery.cjs');
const { createRelayInboxWorker } = require('../electron/dm-relay-inbox-worker.cjs');
const { readStandbyPacketDigest } = require('../electron/dm-standby-packet.cjs');
const { listStagedOutgoingDMText } = require('../electron/dm-outgoing-text.cjs');
const { readActiveAutoRoute } = require('../electron/friends-relay-auto-route-state.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { DMStorageKeyProvider } = require('../electron/dm-storage-keys.cjs');
const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
const { createDMSignalBinding } = require('../electron/dm-signal-binding.cjs');
const { createDMInteractiveOutbox, initializeOriginalIndexEra } = require('../electron/dm-interactive-outgoing.cjs');
const { readFriendsInteractiveHistorySnapshot } = require('../electron/friends-interactive-history.cjs');
const { queueFriendsFileIntent } = require('../electron/dm-outgoing-file-intent.cjs');
const { listFriendsConsentRevocations, listFriendsDirectRoutes, listFriendsDirectRoutesFromTransaction } =
  require('../electron/friends-consent-revocations.cjs');
const { nativeInteractiveScope } = require('../electron/friends-native-interactive-scope.cjs');
const { encodeTemporaryRouteRendezvous, decodeTemporaryRouteRendezvous, prepareTemporaryRouteRendezvous,
  stageTemporaryRouteRendezvousFromTransaction, readCurrentTemporaryRouteRendezvousFromTransaction } =
  require('../electron/friends-temporary-route-rendezvous.cjs');
const { listPendingPeerClosuresFromTransaction } = require('../electron/friends-lifecycle-peer-closure-outbox.cjs');
const { readSignedLifecycleClosuresFromTransaction } = require('../electron/friends-lifecycle-journal.cjs');
const { contactCardLifetimeMs, serializeContactCard } = require('../electron/friends-contact-exchange.cjs');
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { createFriendsFirstContactDispatch } = require('../electron/friends-first-contact-dispatch.cjs');
const { loadFirstContactReceipt } = require('../electron/friends-first-contact-inbox.cjs');
const { listFirstContactIntents } = require('../electron/friends-first-contact-intent.cjs');
const { loadFirstContactResolutionState } = require('../electron/friends-first-contact-resolution-inbox.cjs');
const { loadFirstContactReturn } = require('../electron/friends-first-contact-return.cjs');
const { createFriendsHistoryService } = require('../electron/friends-history-service.cjs');
const { createFriendsRelayDiagnostics } = require('../electron/friends-relay-diagnostics.cjs');
const { createNativeFriendsOwnDeviceBootstrapWorker } = require('../electron/friends-native-own-device-bootstrap.cjs');
const { probeTemporaryRoomEnrollment } = require('../electron/friends-relay-capabilities.cjs');
const { acquireTemporaryRoomRoute } = require('../electron/friends-local-relay-route.cjs');
const { createLocalRelayEnrollmentAdmissions } = require('../electron/friends-local-relay-admissions.cjs');
const { createNativeTemporaryPostAcceptChoice } = require('../electron/friends-temporary-postaccept-choice.cjs');
const { createNativeTemporaryRendezvousSender } = require('../electron/friends-native-temporary-rendezvous-sender.cjs');
const { createTemporaryRouteRendezvousReceiver } = require('../electron/friends-temporary-route-rendezvous-receive.cjs');
const { createNativeTemporaryPostAcceptCandidate } = require('../electron/friends-native-temporary-postaccept-candidate.cjs');
const { createTemporaryFriendsDirectInbox } = require('../electron/friends-temporary-direct-inbox.cjs');
const { createNativeTemporaryDirectRoute } = require('../electron/friends-native-temporary-direct-route.cjs');
const { createNativeFriendsDirectOutbox } = require('../electron/friends-native-direct-outbox.cjs');
const { createNativeFriendsDirectInbox } = require('../electron/friends-native-direct-inbox.cjs');
const { createNativeTemporarySiblingSignalBootstrap, publishTemporarySiblingSignalPreKey } =
  require('../electron/friends-temporary-sibling-signal.cjs');
const { createNativeTemporarySiblingConsent, readNativeTemporarySiblingConsent } =
  require('../electron/friends-native-temporary-sibling-consent.cjs');
const { createNativeTemporaryOwnDeviceConsentControl } = require('../electron/friends-native-temporary-own-device-consent.cjs');
const { registerTemporaryFriendsOwnDeviceSyncIPC } = require('../electron/friends-temporary-own-device-ipc.cjs');
const { listOwnInteractiveAuthorJobsFromTransaction } = require('../electron/friends-own-interactive-author-jobs.cjs');
const { listCurrentOwnTransferJobsFromTransaction } = require('../electron/friends-own-transfer-jobs.cjs');
const { readTemporaryOwnDeviceChoice, beginTemporaryOwnDeviceChoice,
  settleTemporaryOwnDeviceChoice, acquireTemporaryOwnDeviceApproval,
  closeTemporaryOwnDeviceChoice, acknowledgeTemporaryOwnDeviceRevocation } = require('../electron/friends-temporary-own-device-choice.cjs');
const { acquireNativeTemporaryOwnDeviceRelay } = require('../electron/friends-native-temporary-own-device-relay.cjs');
const { openOwnDeviceRelayMailbox } = require('../electron/dm-own-device-relay-mailbox.cjs');
const { createDMOwnDeviceSync } = require('../electron/dm-own-device-sync.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { createFriendsNativeConsentProvider } = require('../electron/friends-native-consent-provider.cjs');
const { createNativeFriendsFirstContactReceiver } = require('../electron/friends-native-first-contact-receiver.cjs');
const { createNativeFriendsFirstContactWorker } = require('../electron/friends-native-first-contact-worker.cjs');
const { createNativeFriendsRequestActions } = require('../electron/friends-native-request-actions.cjs');
const { createNativeFriendsTargetLookup } = require('../electron/friends-native-target-lookup.cjs');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('../electron/friends-accepted-episode.cjs');
const { readFriendsRelationshipEvidenceFromTransaction,
  withCurrentStagedFriendsRelationship, installVerifiedTemporarySiblingRelationship } =
  require('../electron/friends-relationship-proof.cjs');
const { readLifecycleAuthorsFromTransaction, readLifecycleOriginFromTransaction } =
  require('../electron/friends-lifecycle-freshness.cjs');
const { createLifecycleControlPolicy } = require('../electron/friends-lifecycle-control-policy.cjs');
const { ownInteractiveFreshnessOperationId } = require('../electron/friends-own-transfer-dispatch.cjs');
const { FriendsRelayAdmissions } = require('../electron/friends-relay-admissions.cjs');
const { FriendsRelaySelections } = require('../electron/friends-relay-selections.cjs');
const { friendsRelayCapabilityFeatures, probeFriendsRelayCapabilities } = require('../electron/friends-relay-capabilities.cjs');
const { friendsStandbyProposalCapability, friendsStandbyTextCapability } = require('../electron/friends-read-receipt-capability.cjs');
const { publishNativeStandbyCapability, openNativeStandbyCapability, loadNativeStandbyCapability } =
  require('../electron/friends-native-standby-capability.cjs');
const { readCurrentFriendsRelayProposalFromTransaction } = require('../electron/friends-relay-route-proposals.cjs');
const { setFriendsRelayAutoAddFromTransaction, setFriendsRelayAutoRouteFromTransaction } = require('../electron/friends-relay-policy.cjs');
const { saveReceivedFriendsFile, previewReceivedFriendsFile, thumbnailReceivedFriendsFile } = require('../electron/friends-received-file-store.cjs');
const { ensureFriendsSignalIdentity } = require('../electron/friends-signal-local-setup.cjs');
const { fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');

const temporary = path.resolve(process.env.PAWTALK_TEST_SIGNAL_RELAY_DIRECTORY);
app.setPath('userData', path.join(temporary, 'electron'));
app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('disable-gpu-shader-disk-cache');
let clockOffsetMs = 0;
const clock = () => Date.now() + clockOffsetMs;
const requireCurrent = () => true;
const policy = 'community-members';
const maximumRequests = 8;
const qualifyPaw = process.env.PAWTALK_QUALIFY_TWO_SIDED_PAW === '1';
const qualifyLifecycleFreshness = process.env.PAWTALK_QUALIFY_LIFECYCLE_FRESHNESS === '1';
const qualifyPeerClosure = process.env.PAWTALK_QUALIFY_PEER_CLOSURE === '1';
const publicOrigin = 'https://relay.pawtalk.net';

async function firstContactParty(fixture, name, api, native) {
  const source = fixture[name];
  const authority = fixture[`${name}Authority`];
  const { profileId, deviceId, relayId, generationId, fingerprint, rosterHead } = source.expected;
  const normalPaw = qualifyPaw && name === 'sender';
  const partyProfileDirectory = name === 'sender' ? app.getPath('userData') : path.join(temporary, 'electron-' + name);
  const credentials = new CredentialStore(normalPaw ? path.join(partyProfileDirectory, 'credentials')
    : path.join(temporary, `${name}-credentials`), safeStorage);
  const rootBytes = Buffer.from(authority.rootKey, 'base64');
  const deviceBytes = Buffer.from(source.deviceKey, 'base64');
  try {
    await credentials.save('pawtalk:friends:root:v1', rootBytes.toString('base64url'));
    await credentials.save(`pawtalk:friends:device:v1:${profileId}`, JSON.stringify({
      version: 1, profileId, privateKey: deviceBytes.toString('base64url'),
    }));
  } finally {
    rootBytes.fill(0);
    deviceBytes.fill(0);
  }
  const identity = new FriendsIdentity(credentials);
  const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  const root = await identity.get();
  assert.equal(root.profileId, profileId);
  assert.equal(root.profileKey, authority.roster.root);
  assert.equal((await devices.get(profileId)).deviceId, deviceId);
  const initialRoster = name === 'sibling' ? fixture.siblingInitialRoster : undefined;
  if (initialRoster) {
    const initial = await rosters.observe({ localProfileId: profileId, pinnedRoot: root.profileKey,
      proof: initialRoster, nowMs: clock() });
    assert.equal(initial.decision, 'accepted');
  }
  const observed = await rosters.observe({ localProfileId: profileId, pinnedRoot: root.profileKey,
    proof: authority.roster, ...(initialRoster && { headProof: initialRoster }), nowMs: clock() });
  assert.equal(observed.decision, 'accepted');
  assert.equal(observed.head.digest, rosterHead);
  const separatePawDatabase = qualifyPaw && name === 'recipient';
  const separatePawStore = path.join(partyProfileDirectory, 'messenger', profileId);
  if (separatePawDatabase) mkdirSync(separatePawStore, {recursive:true, mode:0o700});
  let database = separatePawDatabase ? path.join(separatePawStore, 'messenger.db') : path.join(temporary, `${name}.db`);
  let storageKey;
  const open = mode => new DMTransactionalState(native.open(database, storageKey, mode), profileId);
  const storage = normalPaw
    ? await new DMStorageKeyProvider({ root: path.join(partyProfileDirectory, 'messenger'), safeStorage })
      .initialize(profileId, ({ databasePath, key }) => {
        database = databasePath;
        storageKey = Buffer.from(key);
        return open('initialize');
      })
    : (storageKey = Buffer.from(fixture[`${name}StorageKey`], 'base64url'), open('initialize'));
  try {
    await initializeOriginalIndexEra(storage, profileId);
    const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
    const grant = { origin: publicOrigin, relayId, generationId, fingerprint, grantId: authority.grantId,
      profileId, deviceId, expiresAtMs: authority.grantExpiresAtMs };
    assert.equal((await admissions.save({ result: grant, expectedRevision: 0, requireCurrent })).status, 'saved');
    const signal = await ensureFriendsSignalIdentity({ api, storage, profileId, deviceId, requireCurrent, allowCreate: true });
    assert.equal(signal.status, 'ready');
    assert.ok(Number.isInteger(signal.registrationId) && signal.registrationId >= 0 && signal.registrationId <= 0x3fff);
    assert.equal(/^[A-Za-z0-9_-]{44}$/.test(signal.signalPublicKey), true);
    const party = { credentials, identity, devices, rosters, root, storage, open, storageKey, partyProfileDirectory, expected: source.expected,
      signal, local: { profileId, deviceId, registrationId: signal.registrationId } };
    await assertProtectedSignalIdentity(api, party);
    return party;
  } catch (error) {
    await storage.close();
    storageKey.fill(0);
    throw error;
  }
}

async function assertProtectedSignalIdentity(api, party) {
  const { profileId, deviceId } = party.local;
  const current = await ensureFriendsSignalIdentity({ api, storage: party.storage, profileId, deviceId, requireCurrent, allowCreate: false });
  assert.deepEqual(current, party.signal);
}

async function directNativeExchange({ api, sender, recipient, route, signal, openTLS, activate, revoke }) {
  const sessions = [];
  try {
    for (const party of [sender, recipient]) {
      sessions.push(await openRelayMailbox({ origin: route.origin, expected: { ...party.expected, scopes: 4 | 8 }, signal, openTLS,
        signChallenge: challenge => party.devices.signRelayChallenge({ ...challenge, clock }) }));
    }
    const [outgoing, incoming] = sessions;
    const address = { senderProfileId: sender.local.profileId, senderDeviceId: sender.local.deviceId,
      recipientProfileId: recipient.local.profileId, recipientDeviceId: recipient.local.deviceId, envelopeId: randomBytes(32).toString('hex') };
    const plain = Buffer.from('Qualification DM after bilateral consent');
    const binding = (party, peer) => createDMSignalBinding({ api, local: party.local, peer: { ...peer.local,
      publicKey: api.PublicKey.deserialize(Buffer.from(peer.signal.signalPublicKey, 'base64url')) } });
    const ciphertext = await sender.storage.transaction(tx => binding(sender, recipient)(tx).encryptMessage(address, plain,
      { requireWhisper: true }));
    const envelope = { recipientId: address.recipientProfileId, recipientDeviceId: address.recipientDeviceId,
      envelopeId: address.envelopeId, expiresAtMs: clock() + 15_000, ciphertext };
    await assert.rejects(() => outgoing.submit(envelope), { code: 'DM_RELAY_MAILBOX_DENIED' });
    await activate();
    await outgoing.submit(envelope);
    const reference = { senderId: address.senderProfileId, senderDeviceId: address.senderDeviceId, envelopeId: address.envelopeId };
    const fetched = await incoming.fetch(reference);
    assert.deepEqual(fetched.ciphertext, ciphertext);
    const decrypted = await recipient.storage.transaction(tx => binding(recipient, sender)(tx).decryptMessage(address, fetched.ciphertext));
    assert.deepEqual(decrypted, plain);
    if (revoke) {
      await revoke();
      await assert.rejects(() => incoming.fetch(reference), { code: 'DM_RELAY_MAILBOX_DENIED' });
      await assert.rejects(() => outgoing.submit(envelope), { code: 'DM_RELAY_MAILBOX_DENIED' });
    }
    return createHash('sha256').update(ciphertext).digest('hex');
  } finally {
    for (const mailbox of sessions) mailbox.close();
  }
}

function openNativeHistory(party, messaging, attachmentFiles, readRelayDiagnostics, readOwnProfileDetails, onNotificationCandidate) {
  return createFriendsHistoryService({
    readIdentity: () => party.identity.get(),
    ...(qualifyPeerClosure && { enablePeerClosureControl: true,
      signLifecycleClosure: (entry, current) => party.devices.signLifecycleClosure(entry,
        { rosters: party.rosters, requireCurrent: current, clock }) }),
    openStore: async profileId => {
      assert.equal(profileId, party.local.profileId);
      return party.storage;
    },
    mayRead: requireCurrent,
    now: clock,
    messaging,
    attachmentFiles,
    readRelayDiagnostics,
    readOwnProfileDetails,
    onNotificationCandidate,
  });
}

async function sendThroughHistory({ sender, recipient, senderHistory, recipientHistory, signal, restoreOnline }) {
  const to = { peerId: recipient.local.profileId };
  const from = { peerId: sender.local.profileId };
  const text = 'Friends conversation sent through the native inbox and outbox';
  const recipientPage = await recipientHistory.conversation(from);
  assert.equal(recipientPage.status, 'ready');
  assert.deepEqual(recipientPage.items, []);
  const offlineFile = path.join(temporary, 'relay-offline');
  let queued;
  let query;
  try {
    const hydrationDeadline = Date.now() + 5000;
    do {
      const senderPage = await senderHistory.conversation(to);
      assert.equal(senderPage.status, 'ready');
      assert.match(senderPage.sendToken ?? '', /^[a-f0-9]{32}$/);
      queued = await senderHistory.sendConversation({ ...to, token: senderPage.sendToken, text });
      if (!restoreOnline || queued.status !== 'unavailable' || Date.now() >= hydrationDeadline) break;
      await delay(50, undefined, { signal });
    } while (true);
    assert.equal(queued.status, 'queued');
    assert.match(queued.messageId, /^[a-f0-9]{64}$/);
    const sent = await senderHistory.conversation(to);
    assert.match(sent.deliveryToken ?? '', /^[a-f0-9]{32}$/);
    query = { ...to, token: sent.deliveryToken, messageIds: [queued.messageId] };
    if (restoreOnline) {
      while (!existsSync(path.join(temporary, 'offline-hit'))) await delay(50, undefined, { signal });
      const status = await senderHistory.deliveryStatuses(query);
      assert.deepEqual(status, { status: 'ready', items: [{ messageId: queued.messageId, deliveryStatus: 'queued' }] });
      assert.deepEqual((await recipientHistory.conversation(from)).items, []);
    }
  } finally {
    if (restoreOnline) unlinkSync(offlineFile);
  }
  await restoreOnline?.();
  let status;
  let received;
  try {
    while (status !== 'device-delivered' || !received) {
      const result = await senderHistory.deliveryStatuses(query);
      assert.equal(result.status, 'ready');
      assert.equal(result.items.length, 1);
      assert.equal(result.items[0].messageId, queued.messageId);
      status = result.items[0].deliveryStatus;
      const page = await recipientHistory.conversation(from);
      assert.equal(page.status, 'ready');
      received = page.items.find(item => item.messageId === queued.messageId);
      if (status !== 'device-delivered' || !received) await delay(100, undefined, { signal });
    }
  } catch (error) {
    throw new Error(`Friends history send did not settle (delivery=${status}, incoming=${!!received})`, { cause: error });
  }
  assert.equal(received.text, text);
  return { messageId: queued.messageId, text };
}

function historyAttachments(sender, recipient, route, observations, recoverAfterExpiry) {
  const source = path.join(temporary, 'native-transfer.png');
  const destination = path.join(temporary, 'saved-transfer.png');
  const protectedRoot = path.join(temporary, 'protected-media');
  const directory = profileId => path.join(protectedRoot, profileId, 'media');
  const width = 704;
  const height = 560;
  const pixels = randomBytes(width * height * 4);
  for (let i = 3; i < pixels.length; i += 4) pixels[i] = 255;
  const bytes = nativeImage.createFromBitmap(pixels, { width, height }).toPNG();
  pixels.fill(0);
  assert.ok(bytes.length > 1024 * 1024 && bytes.length + 16 <= 2 * 1024 * 1024);
  writeFileSync(source, bytes, { flag: 'wx' });
  for (const party of [sender, recipient]) mkdirSync(directory(party.local.profileId), { recursive: true });
  const metadata = { name: path.basename(source), bytes: bytes.length, mediaType: 'image/png', kind: 'image' };
  return {
    metadata, recoverAfterExpiry,
    async requestOriginal(history, target) {
      writeFileSync(path.join(temporary, 'attachment-requested'), '1', { flag: 'wx' });
      const result = await history.requestAttachmentDownload({ ...target, ...(recoverAfterExpiry && { recover: true }) }, requireCurrent);
      if (recoverAfterExpiry) {
        assert.equal(result.status, 'recovering');
        assert.ok(result.expiresAtMs > Date.now());
        assert.deepEqual(await history.requestAttachmentDownload({ ...target, recover: true }, requireCurrent), result);
      } else assert.deepEqual(result, { status: 'queued' });
    },
    onFileRead() {
      const saved = readFileSync(destination);
      assert.equal(saved.equals(bytes), true, 'Save As must return the exact bytes selected in the original file');
    },
    async checkPreviews({ senderHistory, recipientHistory, to, from, messageId }) {
      for (const [history, target] of [[senderHistory, { ...to, direction: 'outgoing' }], [recipientHistory, from]]) {
        const thumbnail = await history.previewAttachment({ ...target, messageId, thumbnail: true }, requireCurrent);
        assert.equal(thumbnail.status, 'ready');
        assert.equal(thumbnail.mediaType, 'image/png');
        assert.ok(thumbnail.bytes.byteLength > 0 && thumbnail.bytes.byteLength <= 384 * 1024);
        const size = nativeImage.createFromBuffer(Buffer.from(thumbnail.bytes)).getSize();
        assert.equal(size.width, 288);
        assert.ok(size.height > 0 && size.height < size.width);
        new Uint8Array(thumbnail.bytes).fill(0);
      }
      const original = await recipientHistory.previewAttachment({ ...from, messageId }, requireCurrent);
      assert.equal(original.status, 'ready');
      assert.deepEqual(Buffer.from(original.bytes), bytes);
      new Uint8Array(original.bytes).fill(0);
    },
    files: {
      directory, pickSource: async () => source,
      async pick(name) {
        assert.equal(name, metadata.name);
        return destination;
      },
      save: options => saveReceivedFriendsFile({ ...options, protectedRoot }),
      preview: previewReceivedFriendsFile,
      thumbnail: options => thumbnailReceivedFriendsFile(options, nativeImage),
      queue: queueFriendsFileIntent,
    },
    transport(party) {
      const peer = party === sender ? recipient : sender;
      function supportsPeer({ localProfileId, localDeviceId, peerProfileId, peerDeviceId, route: actual, consentDigest }) {
        const snapshot = observations.get(party);
        return !!snapshot && snapshot.digest === consentDigest && localProfileId === party.local.profileId &&
          localDeviceId === party.local.deviceId && peerProfileId === peer.local.profileId && peerDeviceId === peer.local.deviceId &&
          actual.origin === route.origin && actual.relayId === route.relayId && actual.generationId === route.generationId &&
          actual.tlsFingerprint === route.tlsFingerprint;
      }
      return { fileTTL: recoverAfterExpiry ? 12_000 : 30_000, directory,
        ...(party === recipient && { deferOriginals: true, ...(recoverAfterExpiry && { supportsRecoveryPeer: supportsPeer }) }),
        ...(recoverAfterExpiry && party === sender && { acceptRecoveryRequests: true }), supportsPeer };
    },
  };
}

async function sendAttachmentThroughHistory({ sender, recipient, senderHistory, recipientHistory, signal, attachment }) {
  const to = { peerId: recipient.local.profileId };
  const from = { peerId: sender.local.profileId };
  const empty = await recipientHistory.conversation(from);
  assert.equal(empty.status, 'ready');
  assert.deepEqual(empty.items, []);
  const before = await senderHistory.conversation(to);
  assert.equal(before.status, 'ready');
  assert.match(before.attachmentToken ?? '', /^[0-9a-f]{32}$/);
  assert.deepEqual(await senderHistory.queueAttachment({ ...to, token: before.attachmentToken }, requireCurrent), { status: 'queued' });
  const after = await senderHistory.conversation(to);
  assert.equal(after.status, 'ready');
  assert.equal(after.items.length, 1);
  const outgoing = after.items[0];
  assert.equal(outgoing.direction, 'outgoing');
  assert.deepEqual(outgoing.attachment, attachment.metadata);
  assert.match(after.deliveryToken ?? '', /^[a-f0-9]{32}$/);
  const { messageId } = outgoing;
  const query = { ...to, token: after.deliveryToken, messageIds: [messageId] };
  let delivered;
  let incoming;
  let requested = false;
  let announced = false;
  try {
    while (delivered !== 'device-delivered' || !incoming) {
      const result = await senderHistory.deliveryStatuses(query);
      assert.equal(result.status, 'ready');
      assert.equal(result.items.length, 1);
      assert.equal(result.items[0].messageId, messageId);
      delivered = result.items[0].deliveryStatus;
      const page = await recipientHistory.conversation(from);
      assert.equal(page.status, 'ready');
      incoming = page.items.find(item => item.messageId === messageId);
      if (incoming && !requested) {
        assert.notEqual(delivered, 'device-delivered');
        assert.deepEqual(incoming.attachment, attachment.metadata);
        if (incoming.attachmentDownload === 'remote') announced = true;
        if (attachment.recoverAfterExpiry && (incoming.attachmentDownload !== 'expired' || delivered !== 'expired')) {
          await delay(100, undefined, { signal });
          continue;
        }
        assert.equal(incoming.attachmentDownload, attachment.recoverAfterExpiry ? 'expired' : 'remote');
        assert.deepEqual(await recipientHistory.previewAttachment({ ...from, messageId }, requireCurrent), { status: 'none' });
        await attachment.requestOriginal(recipientHistory, { ...from, messageId });
        requested = true;
      }
      if (delivered !== 'device-delivered' || !incoming) await delay(100, undefined, { signal });
    }
  } catch (error) {
    throw new Error(`Native attachment did not settle (delivery=${delivered}, incoming=${!!incoming})`, { cause: error });
  }
  assert.equal(incoming.direction, undefined);
  assert.equal(announced, true);
  assert.equal(requested, true);
  assert.equal(incoming.attachmentDownload, undefined);
  const reread = await recipientHistory.conversation(from);
  const changes = await recipientHistory.readConversationUpdates({ ...from, token: reread.deliveryToken,
    cursor: reread.updateCursor, attachmentMessageIds: [messageId] });
  assert.equal(changes.status, 'ready');
  assert.equal(changes.changedItems?.[0]?.messageId, messageId);
  assert.equal(changes.changedItems[0].attachmentDownload, undefined);
  assert.deepEqual(incoming.attachment, attachment.metadata);
  await attachment.checkPreviews({ senderHistory, recipientHistory, to, from, messageId });
  assert.deepEqual(await recipientHistory.saveAttachment({ ...from, messageId }, requireCurrent), { status: 'saved' });
  attachment.onFileRead();
  return { messageId, text: attachment.metadata.name };
}

const interactiveLimits = Object.freeze({ maxPayloadBytes: 8192, maxPendingEnvelopes: 16, maxEnvelopeRecords: 32,
  maxAdmissionBytes: 64 * 1024, journal: { maxEventBytes: 4096, maxEvents: 32, maxJournalBytes: 64 * 1024 } });
const pollTitle = 'Weekend plans';
const checklistTitle = 'Packing list';

async function readSiblingInteractiveProjection(sibling, peerId, messageId) {
  return sibling.storage.transaction(async tx => {
    const row = await tx.readConversationInteractiveItem({ profileId: sibling.local.profileId,
      peerId, messageId, direction: 'incoming', nowMs: clock() });
    return row && readFriendsInteractiveHistorySnapshot(tx, { profileId: sibling.local.profileId,
      peerId, row: { ...row, direction: 'incoming' }, limits: interactiveLimits.journal,
      requireCurrent, localDeviceId: sibling.local.deviceId });
  });
}

async function sendInteractiveThroughHistory({ sender, recipient, senderHistory, recipientHistory, signal, reopenRecipient }) {
  const to = { peerId: recipient.local.profileId };
  const from = { peerId: sender.local.profileId };
  async function waitFor(history, input, ready, step = 'interactive history') {
    const deadline = Date.now() + (process.env.PAWTALK_QUALIFY_INTERACTIVE_SIBLING === '1' ? 25_000 : 9_000);
    for (;;) {
      signal.throwIfAborted();
      const page = await history.conversation(input);
      const item = page.status === 'ready' && ready(page);
      if (item) return { page, item };
      if (Date.now() >= deadline) throw new Error(step + ' unavailable: ' + JSON.stringify({
        status: page.status, canInteract: page.canInteract, canCreateInteractive: page.canCreateInteractive,
        items: page.items?.map(row => ({ text: row.text, kind: row.interactive?.kind, status: row.interactive?.status })),
      }));
      await delay(50, undefined, { signal });
    }
  }
  async function create(operationId, creation) {
    const { page } = await waitFor(senderHistory, to, value => value.canCreateInteractive);
    assert.deepEqual(await senderHistory.createInteractiveMessage({ ...to, token: page.deliveryToken,
      operationId, creation }), { status: 'queued' });
  }
  async function act(history, input, direction, title, action) {
    const { page, item } = await waitFor(history, input, value => value.canInteract &&
      value.items.find(row => row.text === title && row.interactive), title + ' action');
    assert.deepEqual(await history.actOnInteractiveMessage({ ...input, direction, token: page.deliveryToken,
      messageId: item.messageId, action: action(item.interactive) }), { status: 'queued' });
  }
  await create('1'.repeat(32), { kind: 'poll', title: pollTitle, options: ['Saturday', 'Sunday'], showInterim: true });
  const lostReply = path.join(temporary, 'interactive-receipt-lost');
  while (!existsSync(lostReply)) await delay(50, undefined, { signal });
  await waitFor(recipientHistory, from, page => page.items.find(item => item.text === pollTitle && item.interactive),
    'committed poll before receipt retry');
  recipientHistory = await reopenRecipient();
  const reopened = await waitFor(recipientHistory, from, page => page.items.find(item => item.text === pollTitle && item.interactive),
    'poll after recipient SQLCipher reopen');
  assert.deepEqual(reopened.item.interactive.options.map(option => option.label), ['Saturday', 'Sunday']);
  const replayed = path.join(temporary, 'interactive-receipt-replayed');
  while (!existsSync(replayed)) await delay(50, undefined, { signal });
  await act(recipientHistory, from, 'incoming', pollTitle, poll => {
    assert.deepEqual(poll.options.map(option => option.label), ['Saturday', 'Sunday']);
    return { kind: 'vote', choiceId: poll.options[1].id };
  });
  await waitFor(senderHistory, to, page => page.items.find(item => item.text === pollTitle &&
    item.interactive?.tally?.votingProfiles === 1));
  await act(senderHistory, to, 'outgoing', pollTitle, poll => {
    assert.equal(poll.canClose, true);
    return { kind: 'close' };
  });
  await waitFor(recipientHistory, from, page => page.items.find(item => item.text === pollTitle &&
    item.interactive?.status === 'closed' && item.interactive.tally?.votingProfiles === 1));
  await create('2'.repeat(32), { kind: 'checklist', title: checklistTitle, items: ['Camera', 'Coat'] });
  await act(recipientHistory, from, 'incoming', checklistTitle, checklist => {
    assert.deepEqual(checklist.items.map(item => item.label.text), ['Camera', 'Coat']);
    return { kind: 'mark', itemId: checklist.items[0].id, checked: true };
  });
  await waitFor(senderHistory, to, page => page.items.find(item => item.text === checklistTitle &&
    item.interactive?.items[0]?.mark === 'checked'));
}

async function readInteractiveReceipts(authored) {
  const receipts = [];
  for (const { party, address } of authored.values()) {
    const packet = await party.storage.transaction(tx => tx.getOutgoing(address));
    if (/^[0-9a-f]{64}$/.test(packet?.receiptDigest ?? '')) {
      receipts.push({ envelopeId: address.envelopeId, senderDeviceId: address.senderDeviceId, digest: packet.receiptDigest });
    }
  }
  return receipts.sort((left, right) => left.envelopeId.localeCompare(right.envelopeId));
}

async function verifySharedProfile({ sender, recipient, senderHistory, recipientHistory, signal, details, complete }) {
  const to = { peerId: recipient.local.profileId };
  const from = { peerId: sender.local.profileId };
  assert.equal((await senderHistory.conversation(to)).profileExchange, true);
  const before = await recipientHistory.conversation(from);
  assert.equal(before.profileExchange, true);
  assert.deepEqual(await recipientHistory.getPeerProfile(from, requireCurrent), { status: 'unavailable' });
  assert.deepEqual(await senderHistory.shareProfile(to, requireCurrent), { status: complete ? 'queued' : 'unavailable' });
  if (complete) {
    for (;;) {
      const reply = await recipientHistory.getPeerProfile(from, requireCurrent);
      if (reply.status === 'ready') {
        assert.deepEqual(reply.details, details);
        break;
      }
      await delay(70, undefined, { signal });
    }
    while ((await senderHistory.getProfilePublication(to, requireCurrent)).status !== 'submitted') {
      await delay(70, undefined, { signal });
    }
  }
  const after = await recipientHistory.conversation(from);
  assert.deepEqual(after.items, before.items);
  assert.equal(after.unreadFrom, before.unreadFrom);
}

async function acceptNativeRequest({ api, sender, recipient, route, requestId, signal, openTLS, bilateralConsent, revokeConsent,
  selectionRevocation, historyDirect, historyRecovery, historyFiles, recoverAfterExpiry, historyInteractive, historyProfile,
  clockAdvanceMs, returnSelectionMode, candidateRelay, recipientUI }) {
  const createActions = party => createNativeFriendsRequestActions({ identity: party.identity, devices: party.devices,
    rosters: party.rosters, api, policy, maximumRequests, clock, openTLS,
    requireSelectedConsentRoute: bilateralConsent || !!returnSelectionMode });
  let allowRecipientConsent = false;
  let revocations = 0;
  let revocationSettled = false;
  let revocationError = '';
  const observations = new Map();
  const qualifyRouteProposal = historyProfile === 'profile' && (candidateRelay || process.env.PAWTALK_TEST_RELAY_ROUTE_PROPOSAL === '1');
  const proposalPorts = new Map();
  const candidatePorts = new Map();
  const standbyPorts = new Map();
  const deliveryPorts = new Map();
  const lifecyclePorts = new Map();
  const peerClosurePorts = new Map();
  const candidate = candidateRelay?.route ?? { origin: 'https://proposed-relay.pawtalk.net', relayId: '4'.repeat(64), generationId: '5'.repeat(64),
    tlsFingerprint: '6'.repeat(64) };
  const candidateTLS = candidateRelay && fixtureTLS(candidateRelay, candidate.origin, candidate.tlsFingerprint, { pinOnly: true });
  const candidateConsentTTL = candidateRelay ? 30_000 : 12_000;
  const normalStandby = candidateRelay && process.env.PAWTALK_QUALIFY_NORMAL_STANDBY === '1';
  const autoStandby = normalStandby && process.env.PAWTALK_QUALIFY_AUTO_STANDBY_TEXT === '1';
  const exactAutoStandby = autoStandby && process.env.PAWTALK_QUALIFY_EXACT_AUTO_STANDBY_TEXT === '1';
  let exactAutoStageReady = false;
  const selectTestRoute = autoStandby ? (await import('../../../../shared/dm-route-selection.mjs')).selectDMRoute : null;
  const publishedA = new Set();
  const loadedB = new Set();
  async function qualifyUntil(read, description, ttl = 9_000) {
    const expires = clock() + ttl;
    while (clock() < expires) {
      const result = await read();
      if (result) return result;
      await delay(50, undefined, { signal });
    }
    throw new Error(description);
  }
  let candidateAuthenticatedOpens = 0;
  let discloseCandidate = false;
  let standbyFeatureAllowed = true;
  let standbyHistoryMessage;
  const autoStandbyHistoryMessages = [];
  let candidateProbeHandoffs = 0;
  const authoredInteractive = new Map();
  const profileDetails = { nickname: 'Paw QA Profile', bio: 'Native HTTPS', customStatus: 'Hello', avatar: null };
  const attachment = historyFiles ? historyAttachments(sender, recipient, route, observations, recoverAfterExpiry) : undefined;
  const createConsent = party => {
    const qualifiedTLS = candidateTLS ? (origin, fingerprint, options) => {
      if (origin === candidate.origin) {
        candidateAuthenticatedOpens++;
        return candidateTLS(origin, fingerprint, options);
      }
      return openTLS(origin, fingerprint, options);
    } : openTLS;
    const provider = createFriendsNativeConsentProvider({ credentials: party.credentials, friendsIdentity: party.identity,
      now: clock, openTLS: qualifiedTLS, trackRevocations: revokeConsent || historyDirect });
    return {
      ...provider,
      authorize: input => party === sender || allowRecipientConsent ? provider.authorize(input) : null,
      onActiveSnapshot: ({ snapshot }) => observations.set(party, snapshot),
      ...(revokeConsent && { async revoke(input) {
        try {
          const settled = await provider.revoke(input);
          if (settled) revocationSettled = true;
          return settled;
        } catch (error) {
          revocationError = error.code ?? error.name;
          throw error;
        } finally {
          revocations++;
        }
      } }),
    };
  };
  function createHistory(party, requestActions) {
    const consent = bilateralConsent ? createConsent(party) : null;
    if (!historyDirect) return openNativeHistory(party, { requestActions, ...(consent && { acceptedConsent: consent }) });
    const { createNativeFriendsDirectMessaging } = require('../electron/friends-native-direct-messaging.cjs');
    const interactive = historyInteractive ? { ttl: 30_000, pageLimit: 8, limits: interactiveLimits, supportsPeer(permission) {
      const peer = party === sender ? recipient : sender;
      const active = observations.get(party);
      return active?.digest === permission.consentDigest && permission.localProfileId === party.local.profileId &&
        permission.localDeviceId === party.local.deviceId && permission.peerProfileId === peer.local.profileId &&
        permission.peerDeviceId === peer.local.deviceId && permission.route.relayId === route.relayId &&
        permission.route.generationId === route.generationId;
    } } : undefined;
    const profileExchange = historyProfile ? { ttlMs: 15_000, pageLimit: 8, maxPendingEnvelopes: 16, maxPayloadBytes: 16384,
      supportsPeer(permission) {
        const peer = party === sender ? recipient : sender;
        return permission.localProfileId === party.local.profileId && permission.localDeviceId === party.local.deviceId &&
          permission.peerProfileId === peer.local.profileId && permission.peerDeviceId === peer.local.deviceId &&
          permission.route.relayId === route.relayId && permission.route.generationId === route.generationId;
      },
    } : undefined;
    const readOwnProfileDetails = historyProfile
      ? async () => ({ ...profileDetails, presence: 'invisible', shareLastActivity: false }) : undefined;
    const messaging = createNativeFriendsDirectMessaging({ api, devices: party.devices, consent, interactive, profileExchange,
      ...((qualifyLifecycleFreshness || qualifyPeerClosure) && { lifecycleControl: createLifecycleControlPolicy({
        deviceIdentity: party.devices, rosters: party.rosters, readIdentity: () => party.identity.get(), clock }) }),
      ...(qualifyPeerClosure && { enablePeerClosureControl: true }),
      ...(qualifyRouteProposal && { routeDisclosure: { identity: party.identity, ttlMs: Math.max(15_000, candidateConsentTTL),
        ...(normalStandby && {
          prepareCapability: scope => openNativeStandbyCapability({ ...scope, feature: friendsStandbyProposalCapability }),
          async publishCapability(scope) {
            const actor = party === sender ? 'sender' : 'recipient';
            try {
              const expiresAt = await publishNativeStandbyCapability({ ...scope, api, identity: party.identity, devices: party.devices,
                rosters: party.rosters, feature: friendsStandbyProposalCapability });
              console.error(`Qualification A capability ${actor}: mailbox=${scope.lease?.mailbox?.supportsStandbyCapability === true} published=${expiresAt > clock()}`);
              if (expiresAt > clock()) publishedA.add(party);
              return expiresAt;
            } catch (error) {
              console.error(`Qualification A capability ${actor} failed: ${error?.code ?? error?.message}`);
              throw error;
            }
          },
        }),
        candidateConsent: { ttlMs: candidateConsentTTL, supportsPeer: permission => permission.peerProfileId ===
          (party === sender ? recipient : sender).local.profileId },
        supportsPeer: permission => permission.peerProfileId === (party === sender ? recipient : sender).local.profileId &&
          permission.peerDeviceId === (party === sender ? recipient : sender).local.deviceId &&
          permission.route.relayId === route.relayId,
        mayDisclose: (_permission, proposed) => party === sender && discloseCandidate && proposed.relayId === candidate.relayId,
      }, async probeRelayCandidate({ route: requested, requireCurrent, withSend, signal }) {
        if (candidateTLS) return probeFriendsRelayCapabilities({ route: requested, requireCurrent, withSend, signal, openTLS: candidateTLS });
        assert.equal(party, recipient);
        assert.deepEqual(requested, candidate);
        assert.equal(requireCurrent(), true);
        await withSend(() => { candidateProbeHandoffs++; });
        return { route: candidate, version: 1, features: friendsRelayCapabilityFeatures };
      } }),
      ...(candidateRelay && { standbyText: { ...(normalStandby && { async prepareCapability(scope) {
        const request = { ...scope, api, identity: party.identity, devices: party.devices, rosters: party.rosters,
          feature: friendsStandbyTextCapability };
        if (scope.localOnly) {
          const proof = await loadNativeStandbyCapability(request);
          if (proof) loadedB.add(party);
          return proof;
        }
        await publishNativeStandbyCapability(request);
        return openNativeStandbyCapability(request);
      } }), supportsPeer(permission) {
        const peer = party === sender ? recipient : sender;
        return standbyFeatureAllowed && permission.localProfileId === party.local.profileId && permission.localDeviceId === party.local.deviceId &&
          permission.peerProfileId === peer.local.profileId && permission.peerDeviceId === peer.local.deviceId &&
          permission.route.relayId === candidate.relayId && permission.route.generationId === candidate.generationId;
      } } }),
      textTTL: historyRecovery || recoverAfterExpiry || normalStandby ? 30_000 : 15_000,
      ...(exactAutoStageReady && { requireCompleteTextRoster: true }),
      ...(attachment && { attachments: attachment.transport(party) }), clock });
    if (messaging.routeProposals) proposalPorts.set(party, messaging.routeProposals);
    if (messaging.lifecycleFreshness) lifecyclePorts.set(party, messaging.lifecycleFreshness);
    if (messaging.peerClosure) peerClosurePorts.set(party, messaging.peerClosure);
    if (messaging.relayCandidates) candidatePorts.set(party, messaging.relayCandidates);
    if (messaging.standbyText) standbyPorts.set(party, messaging.standbyText);
    if (exactAutoStageReady) assert.equal(typeof messaging.standbyText?.stageExactNewText, 'function');
    if (candidateRelay) deliveryPorts.set(party, { outbox: messaging.outbox, inbox: messaging.inbox });
    const acceptedConsent = { ...messaging.acceptedConsent, async onActiveSnapshot(input) {
      const installed = await messaging.acceptedConsent.onActiveSnapshot(input);
      if (normalStandby) console.error(`Qualification A install ${party === sender ? 'sender' : 'recipient'}: installed=${installed} live=${input.requireCurrent()}`);
      consent.onActiveSnapshot(input);
      return installed;
    }, async refreshActiveRoutes(input) {
      const state = await messaging.acceptedConsent.refreshActiveRoutes(input);
      if (normalStandby) console.error(`Qualification A refresh ${party === sender ? 'sender' : 'recipient'}: active=${state.activeSnapshots.length} scheduled=${Boolean(state.nextRosterCheckAtMs)} retry=${state.retry}`);
      return state;
    } };
    const nativeOutbox = messaging.interactiveOutbox;
    const interactiveOutbox = nativeOutbox && { ...nativeOutbox, async resolveRoute(address, ...options) {
      const selected = await nativeOutbox.resolveRoute(address, ...options);
      if (selected) authoredInteractive.set(address.envelopeId, { party, address });
      return selected;
    } };
    // The test drives the ordinary workers explicitly below to order the
    // forced B reply loss, retry, and cursor observation deterministically.
    const historyDelivery = candidateRelay && !normalStandby ? {
      outbox: { ...messaging.outbox, async resolveRoute(address, signal, scope) {
        if (await scope.storage.transaction(tx => readStandbyPacketDigest(tx, address)) !== null) return null;
        return messaging.outbox.resolveRoute(address, signal, scope);
      } },
      inbox: { ...messaging.inbox, subscribeRoutes({ storage: _storage, ...input }) { return messaging.inbox.subscribeRoutes(input); } },
    } : {};
    const readRelayDiagnostics = normalStandby && createFriendsRelayDiagnostics({ devices: party.devices, consent, clock,
      ...(exactAutoStandby && { probeTimeoutMs: 300 }),
      listStandbyTarget: messaging.standbyText.listSendTarget });
    const observedInbox = exactAutoStandby && party === recipient ? { ...messaging.inbox,
      subscribeRoutes(input) {
        return messaging.inbox.subscribeRoutes({ ...input, replaceRoutes(routes) {
          console.error(`EAR15_EXACT_RECIPIENT_ROUTES total=${routes.length} standby=${routes.some(item => item.generationId === candidate.generationId)}`);
          input.replaceRoutes(routes);
        } });
      } } : messaging.inbox;
    return openNativeHistory(party, { requestActions, ...messaging, ...historyDelivery, acceptedConsent,
      ...(qualifyPeerClosure && { peerClosure: undefined }),
      ...(exactAutoStandby && { inbox: observedInbox }),
      ...(exactAutoStandby && { autoStandbyTextQualification: true }),
      ...(normalStandby && { stageStandby(input) {
        const { target, ...scope } = input;
        return messaging.standbyText.stage(scope, { ...target, digest: target.authorizationDigest });
      } }),
      ...(interactiveOutbox && { interactiveOutbox }) }, attachment?.files, readRelayDiagnostics || undefined, readOwnProfileDetails);
  }
  const senderActions = createActions(sender);
  let received;
  let committedResolution;
  const observeSenderActions = { ...senderActions,
    async receiveResolution(input) {
      const result = await senderActions.receiveResolution(input);
      if (result?.status === 'committed') committedResolution = result;
      if (result?.acknowledged && committedResolution) received = { ...committedResolution, acknowledged: true };
      return result;
    },
  };
  let senderHistory = createHistory(sender, observeSenderActions);
  let recipientHistory = createHistory(recipient, createActions(recipient));
  async function qualifyLifecycleControl() {
    let lastPumpAt = 0;
    let pumpSender = false;
    const controlTrace = [];
    const note = (kind, value) => {
      controlTrace.push([kind, value]);
      if (controlTrace.length > 16) controlTrace.shift();
    };
    async function challengeState(party, peer) {
      const slot = [party.local.profileId, party.local.deviceId,
        peer.local.profileId, peer.local.deviceId].join('.');
      const raw = await party.storage.transaction(tx => tx.getState('friends-lifecycle-challenge-v1', slot));
      if (!raw) return null;
      try {
        const value = JSON.parse(raw.toString('utf8'));
        return { accepted: value.accepted, active: value.expiresAtMs > clock(),
          challenge: value.challengeId?.slice(0, 8) };
      } finally { raw.fill(0); }
    }
    async function responseState(party, peer, episodeId) {
      const pair = [party.local.profileId, peer.local.profileId].join('.');
      const replySlot = [peer.local.profileId, peer.local.deviceId,
        party.local.profileId, party.local.deviceId].join('.');
      const authorSlot = [pair, episodeId, peer.local.deviceId].join('.');
      const read = async (owner, space, slot) => {
        const raw = await owner.storage.transaction(tx => tx.getState(space, slot));
        if (!raw) return null;
        try {
          const value = JSON.parse(raw.toString('utf8'));
          return { accepted: value.accepted, active: value.expiresAtMs > clock(),
            challenge: value.challengeId?.slice(0, 8), state: value.state };
        } finally { raw.fill(0); }
      };
      return { peerReply: await read(peer, 'friends-lifecycle-reply-v1', replySlot),
        localResponse: await read(party, 'friends-lifecycle-responses-v1', authorSlot),
        localWatermark: await read(party, 'friends-lifecycle-watermarks-v1', authorSlot) };
    }
    async function pumpControl() {
      if (clock() - lastPumpAt < 1_000) return;
      lastPumpAt = clock();
      pumpSender = !pumpSender;
      await (pumpSender ? senderHistory : recipientHistory).resumeOutbox();
      note('pump', pumpSender ? 'sender' : 'recipient');
    }
    const peers = [[sender, recipient], [recipient, sender]];
    const episodes = new Map();
    for (const [party, peer] of peers) {
      const localProfileId = party.local.profileId;
      const pair = await new FriendsPairStore({ storage: party.storage, localProfileId })
        .readPair(localProfileId, peer.local.profileId);
      const episodeId = acceptedFriendsEpisode(pair?.pair, localProfileId, peer.local.profileId);
      assert.match(episodeId ?? '', /^[a-f0-9]{64}$/, 'accepted episode must be signed before control delivery');
      episodes.set(party, episodeId);
      const origin = await party.storage.transaction(tx => readLifecycleOriginFromTransaction(tx,
        { profileId: peer.local.profileId, peerId: localProfileId, episodeId }));
      assert.ok(origin?.origin, 'signed local genesis must be durable from acceptance, not seeded after it');
    }
    await qualifyUntil(async () => {
      await pumpControl();
      const imported = await Promise.all(peers.map(async ([party, peer]) =>
        party.storage.transaction(tx => readLifecycleAuthorsFromTransaction(tx,
          { profileId: party.local.profileId, peerId: peer.local.profileId, episodeId: episodes.get(party) }))));
      return imported.every(Boolean);
    }, 'signed genesis did not physically cross established Signal/Relay', 60_000);
    const port = lifecyclePorts.get(recipient);
    assert.ok(port?.request && port?.forStorage);
    const transferId = randomBytes(16).toString('hex');
    const operation = { profileId: recipient.local.profileId, peerId: sender.local.profileId,
      episodeId: episodes.get(recipient), category: 'poll', operationId: ownInteractiveFreshnessOperationId(transferId),
      senderDeviceId: recipient.local.deviceId, recipientDeviceId: sender.local.deviceId,
      role: 'sender', route: { relayId: route.relayId, generationId: route.generationId } };
    const authorize = candidate => recipient.storage.transaction(tx => port.forStorage(recipient.storage)
      .authorizeEpisode(tx, { ...candidate, nowMs: clock() }));
    assert.equal(await authorize(operation), null, 'genesis alone cannot authorize an operation');
    let lastRequestAt = 0;
    let fence;
    try {
      fence = await qualifyUntil(async () => {
        await pumpControl();
        if (clock() - lastRequestAt >= 5_000) {
          lastRequestAt = clock();
          const result = await port.request({ storage: recipient.storage, ...operation, signal, requireCurrent });
          note('poll-request', result?.status);
        }
        return authorize(operation);
      }, 'live E2EE challenge/response did not authorize the exact operation', 50_000);
    } catch (error) {
      throw new Error(`${error.message}; trace=${JSON.stringify(controlTrace)}, challenge=${JSON.stringify(
        await challengeState(recipient, sender))}, reply=${JSON.stringify(
        await responseState(recipient, sender, episodes.get(recipient)))}`);
    }
    assert.equal(typeof fence, 'function');
    assert.equal(fence(), true);
    await qualifyUntil(async () => {
      await pumpControl();
      const prior = await responseState(recipient, sender, episodes.get(recipient));
      return prior.peerReply?.accepted === true &&
        (await challengeState(recipient, sender))?.accepted === true;
    }, 'the first exact lifecycle packets did not settle at both Relay senders', 15_000);
    const checklist = { ...operation, category: 'checklist',
      operationId: ownInteractiveFreshnessOperationId(randomBytes(16).toString('hex')) };
    assert.equal(await authorize(checklist), null, 'poll proof cannot authorize checklist transfer');
    let lastChecklistRequestAt = 0;
    let checklistFence;
    try {
      checklistFence = await qualifyUntil(async () => {
        await pumpControl();
        if (clock() - lastChecklistRequestAt >= 5_000) {
          lastChecklistRequestAt = clock();
          const result = await port.request({ storage: recipient.storage, ...checklist, signal, requireCurrent });
          note('checklist-request', result?.status);
        }
        return authorize(checklist);
      }, 'live E2EE challenge/response did not authorize the checklist transfer', 50_000);
    } catch (error) {
      throw new Error(`${error.message}; trace=${JSON.stringify(controlTrace)}, challenge=${JSON.stringify(
        await challengeState(recipient, sender))}, reply=${JSON.stringify(
        await responseState(recipient, sender, episodes.get(recipient)))}`);
    }
    assert.equal(typeof checklistFence, 'function');
    assert.equal(checklistFence(), true);
    assert.equal(await authorize({ ...operation, operationId: randomBytes(32).toString('hex') }), null);
    assert.equal(await authorize({ ...operation, category: 'checklist' }), null);
    assert.equal(await authorize({ ...operation, route: { ...operation.route,
      generationId: randomBytes(32).toString('hex') } }), null);
    const freshProcess = createLifecycleControlPolicy({ deviceIdentity: recipient.devices,
      rosters: recipient.rosters, readIdentity: () => recipient.identity.get(), clock });
    assert.equal(await recipient.storage.transaction(tx => freshProcess.forStorage(recipient.storage)
      .authorizeEpisode(tx, { ...operation, nowMs: clock() })), null,
    'a restart must not restore positive freshness from durable responses');
    const unavailableLedger = await sender.storage.transaction(tx => readLifecycleAuthorsFromTransaction(tx,
      { profileId: sender.local.profileId, peerId: recipient.local.profileId, episodeId: episodes.get(sender) }));
    assert.equal(unavailableLedger.authors.length, 2);
    assert.equal(unavailableLedger.authors.filter(author => author.deviceId === recipient.local.deviceId).length, 1);
    const missingAuthorOperation = { ...operation, profileId: sender.local.profileId,
      peerId: recipient.local.profileId, episodeId: episodes.get(sender),
      operationId: randomBytes(32).toString('hex'), senderDeviceId: sender.local.deviceId,
      recipientDeviceId: recipient.local.deviceId };
    const senderPort = lifecyclePorts.get(sender);
    await senderPort.request({ storage: sender.storage, ...missingAuthorOperation, signal, requireCurrent });
    assert.equal(await sender.storage.transaction(tx => senderPort.forStorage(sender.storage)
      .authorizeEpisode(tx, { ...missingAuthorOperation, nowMs: clock() })), null,
    'one reachable author must not authorize an episode with two signed lifecycle authors');
    return { signedGenesis: true, exactLiveResponse: true, restartDenied: true, missingAuthorPending: true };
  }
  async function qualifyClosedPeerControl(revoke) {
    const peers = [[sender, recipient], [recipient, sender]];
    const episodes = new Map();
    for (const [party, peer] of peers) {
      const pair = await new FriendsPairStore({ storage: party.storage, localProfileId: party.local.profileId })
        .readPair(party.local.profileId, peer.local.profileId);
      const episodeId = acceptedFriendsEpisode(pair?.pair, party.local.profileId, peer.local.profileId);
      assert.match(episodeId ?? '', /^[a-f0-9]{64}$/);
      episodes.set(party, episodeId);
    }
    let pumpSender = false;
    let lastPumpAt = 0;
    await qualifyUntil(async () => {
      if (clock() - lastPumpAt >= 1_000) {
        lastPumpAt = clock();
        pumpSender = !pumpSender;
        await (pumpSender ? senderHistory : recipientHistory).resumeOutbox();
      }
      const ledgers = await Promise.all(peers.map(([party, peer]) => party.storage.transaction(tx =>
        readLifecycleAuthorsFromTransaction(tx, { profileId: party.local.profileId,
          peerId: peer.local.profileId, episodeId: episodes.get(party) }))));
      return ledgers.every(Boolean);
    }, 'bilateral signed genesis did not cross established Signal before block', 60_000);
    await revoke();
    const pending = await recipient.storage.transaction(tx => listPendingPeerClosuresFromTransaction(tx,
      { profileId: recipient.local.profileId, nowMs: clock() }));
    if (pending?.length !== 1) {
      const signed = await recipient.storage.transaction(tx => readSignedLifecycleClosuresFromTransaction(tx,
        { profileId: recipient.local.profileId, deviceId: recipient.local.deviceId, peerId: sender.local.profileId }));
      throw new Error(`expected staged ticket, got pending=${pending?.length} signed=${signed?.length} action=${signed?.at(-1)?.action}`);
    }
    assert.equal(pending?.length, 1, 'closed pair and signed journal must atomically stage one protected control ticket');
    assert.equal(pending[0].episodeId, episodes.get(recipient));
    const ordinary = await openRelayMailbox({ origin: publicOrigin, expected: recipient.expected, signal, openTLS,
      signChallenge: challenge => recipient.devices.signRelayChallenge({ ...challenge, clock }) });
    try {
      await assert.rejects(() => ordinary.submit({ recipientId: sender.local.profileId,
        recipientDeviceId: sender.local.deviceId, envelopeId: randomBytes(32).toString('hex'),
        expiresAtMs: clock() + 10_000, ciphertext: Buffer.from([api.CiphertextMessageType.Whisper, 1]) }),
      { code: 'DM_RELAY_MAILBOX_DENIED' }, 'the control ticket cannot reopen ordinary DM after block');
    } finally { ordinary.close(); }
    const senderPort = peerClosurePorts.get(recipient);
    const receiverPort = peerClosurePorts.get(sender);
    assert.ok(senderPort?.send && receiverPort?.receive);
    let lastAttemptAt = 0;
    const applied = await qualifyUntil(async () => {
      if (clock() - lastAttemptAt < 1_000) return false;
      lastAttemptAt = clock();
      await senderPort.send({ storage: recipient.storage, profileId: recipient.local.profileId, signal, requireCurrent });
      const received = await receiverPort.receive({ storage: sender.storage, profileId: sender.local.profileId,
        deviceId: sender.local.deviceId, signal, requireCurrent });
      return received.imported === 1;
    }, 'post-block signed closure did not cross the separate pinned Relay control ticket', 30_000);
    assert.equal(applied, true);
    const watermarkKey = [sender.local.profileId, recipient.local.profileId, episodes.get(sender),
      recipient.local.deviceId].join('.');
    const readWatermark = () => sender.storage.transaction(async tx => {
      const bytes = await tx.getState('friends-lifecycle-watermarks-v1', watermarkKey);
      try { return bytes && JSON.parse(bytes.toString('utf8')); } finally { bytes?.fill(0); }
    });
    assert.equal((await readWatermark())?.state, 'block');
    await sender.storage.close();
    sender.storage = sender.open('open');
    assert.equal((await readWatermark())?.state, 'block', 'terminal author watermark survives protected reopen');
    const unchanged = await new FriendsPairStore({ storage: sender.storage,
      localProfileId: sender.local.profileId }).readPair(sender.local.profileId, recipient.local.profileId);
    assert.equal(unchanged?.pair?.blocked, false);
    assert.ok(unchanged?.pair?.friendSinceMs, 'peer closure does not forge a local relationship change');
    return { signedGenesis: true, blockedAuthorApplied: true, restartRetained: true, ordinaryDenied: true };
  }
  let directDigest;
  let historyMessage;
  let settledResolution;
  let interactiveReceipts;
  let lifecycleResult;
  const resolutionState = () => loadFirstContactResolutionState({ storage: sender.storage, localProfileId: sender.local.profileId,
    localDeviceId: sender.local.deviceId, peerProfileId: recipient.local.profileId, peerDeviceId: recipient.local.deviceId,
    requestId, envelopeId: requestId, route, now: clock });
  try {
    if (recipientUI) {
      await recipientHistory.close();
      await recipient.storage.close();
      await recipientUI.start();
      assert.equal((await senderHistory.requests({ cursor: null })).status, 'ready');
      while (!received) await recipientUI.progress();
      await recipientUI.close();
      recipient.storage = recipient.open('open');
      recipientHistory = createHistory(recipient, createActions(recipient));
    } else {
      const page = await recipientHistory.requests({ cursor: null });
      assert.equal(page.status, 'ready');
      const row = page.rows.find(item => item.peerId === sender.local.profileId);
      assert.ok(row?.actionToken, 'pending inbound request must offer a scoped accept action');
      assert.deepEqual(await recipientHistory.resolveRequest({ peerId: row.peerId, token: row.actionToken, kind: 'accept' }),
        { status: 'queued' });
    }
    if (bilateralConsent || returnSelectionMode) {
      const { profileId: localProfileId, deviceId: localDeviceId } = recipient.local;
      const slot = { localDeviceId, peerProfileId: sender.local.profileId };
      const selected = await new FriendsRelaySelections({ storage: recipient.storage, localProfileId }).read(slot);
      assert.deepEqual(selected, { localProfileId, ...slot,
        route: bilateralConsent ? route : null, revision: bilateralConsent ? 1 : returnSelectionMode === 'removed' ? 2 : 0 });
    }
    assert.equal((await senderHistory.requests({ cursor: null })).status, 'ready');
    while (!received) await delay(50, undefined, { signal });
    assert.equal(received.status, 'committed');
    assert.equal(received.decision, 'friends');
    if (bilateralConsent) {
      const halfConfirmed = path.join(temporary, 'half-confirmed');
      while (!existsSync(halfConfirmed)) await delay(50, undefined, { signal });
      assert.equal(observations.size, 0);
      const revoke = revokeConsent ? async () => {
        const peerId = sender.local.profileId;
        if (selectionRevocation) {
          await recipientHistory.withRelaySelectionAccess(profileId => recipient.devices.get(profileId), async scope => {
            const choices = new FriendsRelaySelections({ storage: scope.storage, localProfileId: scope.profileId, clock });
            const slot = { localDeviceId: scope.localDeviceId, peerProfileId: peerId };
            const previous = await choices.read(slot);
            assert.deepEqual(previous.route, route);
            const revoked = await choices.revoke({ ...slot, expectedRevision: previous.revision, requireCurrent: scope.requireCurrent });
            assert.equal(revoked.status, 'revoked');
            const selected = await choices.select({ ...slot, route, expectedRevision: revoked.selection.revision,
              requireCurrent: scope.requireCurrent });
            assert.equal(selected.status, 'selected');
          });
          await recipientHistory.resumeOutbox();
        } else {
          const inspected = await recipientHistory.getRelationship({ peerId });
          assert.equal(inspected.relationship, 'friends');
          const changed = await recipientHistory.changeRelationship({ peerId, token: inspected.token, action: 'block' });
          if (qualifyPeerClosure && changed.status !== 'updated') {
            const snapshot = await new FriendsPairStore({ storage: recipient.storage,
              localProfileId: recipient.local.profileId }).readPair(recipient.local.profileId, peerId);
            throw new Error(`peer closure block failed: ${changed.status} pair=${JSON.stringify(snapshot?.pair)} now=${clock()}`);
          }
          assert.deepEqual(changed, { status: 'updated' });
        }
        while (revocations === 0) await delay(50, undefined, { signal });
        assert.equal(revocationSettled, false, 'lost authenticated reply must leave the revocation pending');
        await recipientHistory.close();
        recipient.storage = recipient.open('open');
        assert.equal((await listFriendsConsentRevocations({ storage: recipient.storage, localProfileId: recipient.local.profileId,
          nowMs: clock() })).length, 1, 'the pending invalidation must survive reopen');
        recipientHistory = createHistory(recipient, createActions(recipient));
        assert.equal((await recipientHistory.getRelationship({ peerId })).relationship, selectionRevocation ? 'friends' : 'blocked');
        try {
          while (!revocationSettled) await delay(50, undefined, { signal });
        } catch (error) {
          throw new Error(`Revocation did not settle after reopening (attempts=${revocations}, last error=${revocationError})`, { cause: error });
        }
        assert.equal(revocations, 2);
      } : undefined;
      async function activate() {
        allowRecipientConsent = true;
        await recipientHistory.resumeOutbox();
        while (!observations.has(recipient)) await delay(50, undefined, { signal });
        await senderHistory.resumeOutbox();
        while (!observations.has(sender)) await delay(50, undefined, { signal });
        for (const [party, peer] of [[recipient, sender], [sender, recipient]]) {
          const snapshot = observations.get(party);
          assert.equal(snapshot.context.localDeviceId, party.local.deviceId);
          assert.equal(snapshot.context.peerDeviceId, peer.local.deviceId);
          assert.deepEqual(snapshot.context.route, route);
          assert.ok(snapshot.sendRevision > 0 && snapshot.receiveRevision > 0);
        }
      }
      if (historyDirect) {
        await activate();
        if (qualifyPeerClosure) {
          const peerClosure = await qualifyClosedPeerControl(revoke);
          const receipt = settledResolution ?? await resolutionState();
          assert.match(receipt?.digest ?? '', /^[a-f0-9]{64}$/);
          return { resolutionDigest: receipt.digest, peerClosure };
        }
        lifecycleResult = qualifyLifecycleFreshness ? await qualifyLifecycleControl() : undefined;
        if (qualifyLifecycleFreshness) {
          const receipt = settledResolution ?? await resolutionState();
          assert.match(receipt?.digest ?? '', /^[a-f0-9]{64}$/);
          return { resolutionDigest: receipt.digest, lifecycleControl: lifecycleResult };
        }
        let restoreOnline;
        if (historyRecovery) {
          const { createNativeFriendsDirectMessaging } = require('../electron/friends-native-direct-messaging.cjs');
          const { listStagedOutgoingDMText } = require('../electron/dm-outgoing-text.cjs');
          const { readPendingSiblingConsentIntentsFromTransaction } = require('../electron/friends-accepted-consent.cjs');
          const strictConsent = createConsent(sender);
          const strict = createNativeFriendsDirectMessaging({ api, devices: sender.devices, consent: strictConsent,
            textTTL: 30_000, clock, requireCompleteTextRoster: true });
          const snapshot = observations.get(sender);
          await strict.acceptedConsent.onActiveSnapshot({ snapshot, storage: sender.storage, leaseSignal: signal, requireCurrent });
          const targetScope = { storage: sender.storage, profileId: sender.local.profileId, peerId: recipient.local.profileId,
            signal, requireCurrent };
          const pairScope = { ...targetScope, expectedPairRevision: snapshot.context.pairRevision,
            friendSinceMs: snapshot.context.friendSinceMs };
          let held;
          assert.equal(await strictConsent.withTextRoster(pairScope, async scope => {
            held = scope;
            assert.equal(scope.localDeviceId, sender.local.deviceId);
            assert.equal(scope.rosterHead, recipient.expected.rosterHead);
            assert.equal(scope.deviceIds.length, 2);
            assert.ok(scope.deviceIds.includes(recipient.local.deviceId));
            return sender.storage.transaction(tx => scope.verifyPair(tx), () => assert.equal(scope.requireCurrent(), true));
          }), true);
          assert.equal(held.requireCurrent(), false, 'a released roster scope cannot authorize a later writer');
          assert.equal(await strictConsent.withTextRoster({ ...pairScope, expectedPairRevision: pairScope.expectedPairRevision + 1 },
            () => assert.fail('a stale pair must not acquire the multi-device authority')), null);
          const planned = await strict.outbox.resolveRecipients(targetScope);
          assert.equal(planned.status, 'partial', 'the signed roster has a sibling with no direct consent');
          assert.deepEqual(planned.targets, [{ peerDeviceId: recipient.local.deviceId, digest: snapshot.digest }]);
          assert.deepEqual(await strict.stage({ ...targetScope, store: sender.storage, friendSinceMs: snapshot.context.friendSinceMs,
            expectedPairRevision: snapshot.context.pairRevision, messageId: randomBytes(32).toString('hex'), text: 'Strict roster fixture' }),
          { status: 'unavailable' });
          const queued = await listStagedOutgoingDMText({ storage: sender.storage, senderProfileId: sender.local.profileId,
            senderDeviceId: sender.local.deviceId, nowMs: clock() });
          assert.deepEqual(queued.items, [], 'the strict target set may not queue a single partial copy');
          const readPending = () => strictConsent.withTextRoster({ ...pairScope, storage: sender.storage }, roster =>
            sender.storage.transaction(tx => readPendingSiblingConsentIntentsFromTransaction(tx, {
              localProfileId: targetScope.profileId, peerProfileId: targetScope.peerId, roster, nowMs: clock(),
            })));
          const pendingSibling = await readPending();
          assert.equal(pendingSibling.length, 1);
          assert.equal(pendingSibling[0].kind, 'existing-friend-device');
          assert.notEqual(pendingSibling[0].peerDeviceId, recipient.local.deviceId);
          assert.ok(pendingSibling[0].scope.deviceIds.includes(pendingSibling[0].peerDeviceId));
          assert.match(pendingSibling[0].operationId, /^[0-9a-f]{64}$/);
          settledResolution = await resolutionState();
          assert.equal(settledResolution?.acknowledged, true);
          const initial = new Map(observations);
          const locator = { storage: sender.storage, direction: 'outgoing', localProfileId: sender.local.profileId,
            localDeviceId: sender.local.deviceId, peerProfileId: recipient.local.profileId, requestId };
          const original = await loadFirstContactReturn({ ...locator, nowMs: clock() });
          assert.ok(original?.expiresAtMs > clock(), 'first-contact return must still be live before simulated expiry');
          await Promise.all([senderHistory.close(), recipientHistory.close()]);
          writeFileSync(path.join(temporary, 'advance-clock'), '1', { flag: 'wx' });
          writeFileSync(path.join(temporary, 'relay-offline'), '1', { flag: 'wx' });
          clockOffsetMs = clockAdvanceMs;
          assert.ok(clock() > original.expiresAtMs);
          observations.clear();
          sender.storage = sender.open('open');
          recipient.storage = recipient.open('open');
          assert.deepEqual(await readPending(), pendingSibling, 'the pending sibling intent must survive an exact protected reopen');
          assert.equal(await loadFirstContactReturn({ ...locator, storage: sender.storage, nowMs: clock() }), null);
          senderHistory = createHistory(sender, observeSenderActions);
          recipientHistory = createHistory(recipient, createActions(recipient));
          restoreOnline = async () => {
            await Promise.all([senderHistory.resumeOutbox(), recipientHistory.resumeOutbox()]);
            while (observations.size !== 2) await delay(50, undefined, { signal });
            for (const party of [sender, recipient]) {
              const before = initial.get(party);
              const restored = observations.get(party);
              assert.match(restored.digest ?? '', /^[a-f0-9]{64}$/);
              assert.equal(restored.digest, before.digest);
              assert.equal(restored.sendRevision, before.sendRevision);
              assert.equal(restored.receiveRevision, before.receiveRevision);
              assert.deepEqual(restored.context.route, before.context.route);
              assert.ok(restored.expiresAtMs > clock() && restored.expiresAtMs > original.expiresAtMs);
            }
          };
        }
        if (historyInteractive) {
          await sendInteractiveThroughHistory({ sender, recipient, senderHistory, recipientHistory, signal, async reopenRecipient() {
            await recipientHistory.close();
            recipient.storage = recipient.open('open');
            recipientHistory = createHistory(recipient, createActions(recipient));
            writeFileSync(path.join(temporary, 'interactive-recipient-reopened'), '1', { flag: 'wx' });
            return recipientHistory;
          } });
          do {
            interactiveReceipts = await readInteractiveReceipts(authoredInteractive);
            if (interactiveReceipts.length === 5) break;
            await delay(50, undefined, { signal });
          } while (true);
          assert.equal(authoredInteractive.size, 5);
        } else {
          historyMessage = attachment ? await sendAttachmentThroughHistory({ sender, recipient, senderHistory, recipientHistory,
            signal, attachment }) : await sendThroughHistory({ sender, recipient, senderHistory, recipientHistory, signal, restoreOnline });
          if (historyProfile) await verifySharedProfile({ sender, recipient, senderHistory, recipientHistory,
            signal, details: profileDetails, complete: historyProfile === 'profile' });
          if (qualifyRouteProposal) {
            const io = (party, peer) => ({ storage: party.storage, profileId: party.local.profileId, peerId: peer.local.profileId,
              peerDeviceId: peer.local.deviceId, signal, requireCurrent });
            const outgoing = proposalPorts.get(sender), incoming = proposalPorts.get(recipient);
            assert.equal(await incoming.read(io(recipient, sender)), null);
            const grant = { origin: candidate.origin, relayId: candidate.relayId, generationId: candidate.generationId,
              fingerprint: candidate.tlsFingerprint, profileId: sender.local.profileId, deviceId: sender.local.deviceId,
              grantId: candidateRelay?.grants[sender.local.profileId] ?? 'fixture-proposal-only',
              expiresAtMs: candidateRelay?.expiresAtMs ?? clock() + 120_000 };
            const admissions = new FriendsRelayAdmissions({ storage: sender.storage, profileId: sender.local.profileId, clock });
            assert.equal((await admissions.save({ result: grant, expectedRevision: 0, requireCurrent })).status, 'saved');
            const proposed = { ...io(sender, recipient), route: candidate };
            if (normalStandby) {
              const profile = { peerId: recipient.local.profileId };
              await qualifyUntil(() => publishedA.size === 2, 'The active A workers did not publish both signed proposal capability proofs', 18_000);
              const hidden = await senderHistory.listRelayCandidates(profile, requireCurrent);
              assert.equal(hidden.status, 'ready');
              assert.equal(hidden.offers, undefined);
              discloseCandidate = true;
              const view = await senderHistory.listRelayCandidates(profile, requireCurrent);
              assert.equal(view.status, 'ready');
              assert.deepEqual(view.offers?.map(item => item.label), [new URL(candidate.origin).host]);
              assert.deepEqual(Object.keys(view.offers[0]).sort(), ['device', 'label', 'token']);
              const action = { ...profile, token: view.offers[0].token };
              assert.deepEqual(await senderHistory.offerRelayCandidate(action, requireCurrent), { status: 'submitted' });
              assert.deepEqual(await senderHistory.offerRelayCandidate(action, requireCurrent), { status: 'unavailable' });
            } else {
            assert.deepEqual(await outgoing.stage(proposed), { status: 'unavailable' });
            discloseCandidate = true;
            assert.deepEqual(await outgoing.stage({ ...proposed, route: { ...candidate, tlsFingerprint: '1'.repeat(64) } }),
              { status: 'unavailable' });
            assert.deepEqual(await outgoing.stage(proposed), { status: 'queued' });
            assert.equal(await incoming.read(io(recipient, sender)), null, 'local staging does not publish to the carrier');
            discloseCandidate = false;
            assert.deepEqual(await outgoing.submit(io(sender, recipient)), { status: 'unavailable' });
            discloseCandidate = true;
            assert.deepEqual(await outgoing.stage(proposed), { status: 'queued' });
            assert.deepEqual(await outgoing.submit(io(sender, recipient)), { status: 'submitted' });
            assert.deepEqual(await outgoing.submit(io(sender, recipient)), { status: 'submitted' });
            }
            let verified;
            while (!(verified = await incoming.read(io(recipient, sender)))) await delay(50, undefined, { signal });
            assert.deepEqual(verified.route, candidate);
            assert.equal(verified.revision, 1);
            assert.equal(verified.expiresAtMs, grant.expiresAtMs);
            const readPrivateOffer = () => recipient.storage.transaction(tx => readCurrentFriendsRelayProposalFromTransaction(tx, {
              ...io(recipient, sender), deviceId: recipient.local.deviceId, clock,
            }));
            const privateOffer = await readPrivateOffer();
            assert.match(privateOffer.rendezvous.id, /^[0-9a-f]{64}$/);
            assert.notEqual(privateOffer.rendezvous.id, privateOffer.address.envelopeId);
            if (candidateRelay) {
              assert.ok(privateOffer.rendezvous.expiresAtMs - privateOffer.issuedAtMs <= candidateConsentTTL);
            } else assert.equal(privateOffer.rendezvous.expiresAtMs - privateOffer.issuedAtMs, candidateConsentTTL);
            const selectedRoute = async () => new FriendsRelaySelections({ storage: recipient.storage,
              localProfileId: recipient.local.profileId }).read({ localDeviceId: recipient.local.deviceId, peerProfileId: sender.local.profileId });
            assert.deepEqual((await selectedRoute()).route, route);
            assert.equal((await new FriendsRelayAdmissions({ storage: recipient.storage, profileId: recipient.local.profileId, clock })
              .read({ relayId: candidate.relayId, deviceId: recipient.local.deviceId })).result, null);
            const scope = { peerId: sender.local.profileId };
            const listCandidates = () => recipientHistory.listRelayCandidates(scope, requireCurrent);
            const checkCandidate = token => recipientHistory.checkRelayCandidate({ ...scope, token }, requireCurrent);
            const pending = await listCandidates();
            assert.equal(pending.status, 'ready');
            assert.equal(pending.items.length, 1);
            assert.equal(pending.items[0].status, 'pending-admission');
            assert.deepEqual(pending.items[0].route, candidate);
            assert.deepEqual(await checkCandidate(pending.items[0].token), { status: 'unavailable' });
            assert.equal(candidateProbeHandoffs, 0);
            await recipientHistory.close();
            recipient.storage = recipient.open('open');
            assert.deepEqual(await incoming.read(io(recipient, sender)), verified);
            assert.deepEqual((await readPrivateOffer()).rendezvous, privateOffer.rendezvous);
            assert.deepEqual((await selectedRoute()).route, route);
            recipientHistory = createHistory(recipient, createActions(recipient));
            const opened = await recipientHistory.conversation(scope);
            assert.equal(opened.status, 'ready');
            let afterReopen;
            while (!(afterReopen = (await listCandidates()).items?.[0])) await delay(50, undefined, { signal });
            assert.equal(afterReopen.status, 'pending-admission');
            const admitted = { ...grant, profileId: recipient.local.profileId, deviceId: recipient.local.deviceId,
              grantId: candidateRelay?.grants[recipient.local.profileId] ?? grant.grantId };
            const ownAdmissions = new FriendsRelayAdmissions({ storage: recipient.storage, profileId: admitted.profileId, clock });
            assert.equal((await ownAdmissions.save({ result: admitted, expectedRevision: 0, requireCurrent })).status, 'saved');
            const ready = await listCandidates();
            assert.equal(ready.items[0].status, 'ready-to-confirm');
            assert.equal(candidateProbeHandoffs, candidateRelay ? 0 : 1);
            assert.deepEqual(await checkCandidate(ready.items[0].token), { status: 'unavailable' });
            assert.deepEqual((await listCandidates()).items.map(item => item.status), ['ready-to-confirm']);
            assert.equal(candidateProbeHandoffs, candidateRelay ? 0 : 1);
            assert.deepEqual((await selectedRoute()).route, route);
            if (candidateRelay) {
              const actors = [[sender, recipient], [recipient, sender]].map(([party, peer]) => {
                const port = candidatePorts.get(party);
                const input = { ...io(party, peer), deviceId: party.local.deviceId, route: candidate, revision: 1 };
                return { port, input, async approval() {
                  const exact = await port.prepareApproval(input);
                  assert.ok(exact, 'Explicit approval must have one exact current proposal');
                  return { ...input, peerDeviceId: exact.peerDeviceId, expected: exact };
                } };
              });
              const [first, second] = actors;
              const listed = await first.port.list(first.input);
              assert.equal(listed.length, 1);
              assert.equal(listed[0].candidate.canConfirm, true, 'Sender must be able to confirm the proposal published to this peer');
              assert.equal(ready.items[0].canConfirm, true);
              assert.equal(candidateAuthenticatedOpens, 0, 'Public compatibility was the only pre-confirmation B network');
              const approvals = [await first.approval(), await second.approval()];
              assert.equal(approvals[0].expected.proof, approvals[1].expected.proof);
              let standbySender = standbyPorts.get(sender), standbyRecipient = standbyPorts.get(recipient);
              const standbyMessage = { messageId: 'f'.repeat(64), text: 'Fresh protected message on standby Relay B' };
              const standbySend = { ...approvals[0], ...standbyMessage };
              assert.deepEqual(await standbySender.send(standbySend), { status: 'unavailable' });
              assert.equal(candidateAuthenticatedOpens, 0, 'Unapproved text attempts must not authenticate to B');
              async function authorizeFromHistory(history, scope) {
                const request = { peerId: scope.peerId };
                const list = await history.listRelayCandidates(request, requireCurrent);
                const item = list.items?.find(row => row.canConfirm === true);
                assert.ok(item);
                const status = await history.confirmRelayCandidate({ ...request, token: item.token }, requireCurrent,
                  async ({ peerId, route }) => {
                    assert.equal(peerId, scope.peerId);
                    assert.deepEqual(route, candidate);
                    return true; // Trusted confirmation callback stands in for the native dialog.
                  });
                assert.equal(status.status, 'ready');
                return status.candidate.status;
              }
              assert.equal(normalStandby ? await authorizeFromHistory(senderHistory, first.input)
                : (await first.port.approve(approvals[0])).status, 'awaiting-peer-confirmation');
              assert.deepEqual(await standbySender.send(standbySend), { status: 'unavailable' });
              const stillUnapproved = (await second.port.list(second.input))[0].candidate;
              assert.equal(stillUnapproved.status, 'ready-to-confirm');
              assert.equal(stillUnapproved.canConfirm, true);
              assert.equal(candidateAuthenticatedOpens, 1, 'Only the first explicit approval may authenticate to B');
              assert.equal(normalStandby ? await authorizeFromHistory(recipientHistory, second.input)
                : (await second.port.approve(approvals[1])).status, 'awaiting-peer-confirmation');
              for (const [index, actor] of actors.entries()) {
                let observed;
                const deadline = clock() + 4_000;
                do {
                  if (normalStandby) {
                    const history = index === 0 ? senderHistory : recipientHistory;
                    observed = (await history.listRelayCandidates({ peerId: actor.input.peerId }, requireCurrent)).items?.[0];
                  } else observed = (await actor.port.list(actor.input))[0]?.candidate;
                  if (observed?.status === 'confirmed-standby') break;
                  assert.ok(clock() < deadline,
                    'B consent did not become active: ' + observed?.status + ' after ' + candidateAuthenticatedOpens + ' bound opens');
                  await delay(200, undefined, { signal });
                } while (true);
                assert.deepEqual(observed.route, candidate);
                assert.equal(observed.canConfirm, undefined);
                const { storage, profileId: localProfileId, deviceId: localDeviceId, peerId: peerProfileId } = actor.input;
                const selection = await new FriendsRelaySelections({ storage, localProfileId }).read({ localDeviceId, peerProfileId });
                assert.deepEqual(selection.route, route, 'B consent must not replace selected A');
              }
              async function sendChoice(history, peerId) {
                const view = await history.conversation({ peerId });
                if (!view.sendToken) return null;
                const choice = await history.listStandbySendTarget({ peerId, token: view.sendToken }, requireCurrent);
                return choice.status === 'ready' ? choice : null;
              }
              if (normalStandby) {
                await qualifyUntil(async () => await sendChoice(senderHistory, recipient.local.profileId) &&
                  await sendChoice(recipientHistory, sender.local.profileId), 'Signed B advertisements did not seed both protected capability caches', 13_000);
                assert.equal(loadedB.size, 2);
              }
              if (exactAutoStandby) {
                settledResolution = await resolutionState();
                assert.equal(settledResolution?.acknowledged, true,
                  'capture the original request receipt before the long return interval expires its lookup');
                const peerId = recipient.local.profileId;
                await Promise.all([senderHistory.close(), recipientHistory.close()]);
                sender.storage = sender.open('open');
                recipient.storage = recipient.open('open');
                exactAutoStageReady = true;
                senderHistory = createHistory(sender, createActions(sender));
                recipientHistory = createHistory(recipient, createActions(recipient));
                await qualifyUntil(async () => {
                  const view = await senderHistory.conversation({ peerId });
                  const diagnostic = await senderHistory.relayDiagnostics({ peerId, token: view.draftToken }, requireCurrent);
                  return diagnostic.availability === 'reachable' && diagnostic.backupRoute === candidate.origin;
                }, 'A must have an active authenticated diagnostic route before the timed lookup', 20_000);
                await sender.storage.transaction(tx => setFriendsRelayAutoRouteFromTransaction(tx, sender.local.profileId, true));
                const timeoutMarker = path.join(temporary, 'relay-lookup-timeout');
                const timingPair = (await new FriendsPairStore({ storage: sender.storage,
                  localProfileId: sender.local.profileId }).readPair(sender.local.profileId, peerId)).pair;
                const currentB = await standbySender.listSendTarget({ ...io(sender, recipient),
                  friendSinceMs: timingPair.friendSinceMs, pairRevision: timingPair.revision });
                assert.ok(currentB?.expiresAtMs > clock(), 'the active B capability must be current');
                console.error(`EAR15_EXACT_B_TIMING invitationRemainingMs=${privateOffer.rendezvous.expiresAtMs - clock()} activeRemainingMs=${currentB.expiresAtMs - clock()}`);
                writeFileSync(timeoutMarker, 'guarded lookup response withheld before packet preparation');
                let autoQueued;
                const autoText = 'Fresh exact-audience text on standby B after A lookup timeout';
                try {
                  const view = await senderHistory.conversation({ peerId });
                  autoQueued = await senderHistory.sendConversation({ peerId, token: view.sendToken,
                    text: autoText });
                } finally { unlinkSync(timeoutMarker); }
                assert.equal(existsSync(path.join(temporary, 'relay-lookup-timeout-hit')), true,
                  'the Go A Relay must observe the timed-out authenticated lookup');
                assert.equal(autoQueued?.status, 'queued', JSON.stringify(autoQueued));
                assert.ok(await sender.storage.transaction(tx => readStandbyPacketDigest(tx,
                  { envelopeId: autoQueued.messageId, senderProfileId: sender.local.profileId, senderDeviceId: sender.local.deviceId,
                    recipientProfileId: peerId, recipientDeviceId: recipient.local.deviceId })),
                'the new exact packet must be durably addressed to B');
                const activePair = (await new FriendsPairStore({ storage: sender.storage,
                  localProfileId: sender.local.profileId }).readPair(sender.local.profileId, peerId)).pair;
                const activeRoute = await sender.storage.transaction(tx => readActiveAutoRoute(tx, {
                  profileId: sender.local.profileId, peerId, friendSinceMs: activePair.friendSinceMs,
                  pairRevision: activePair.revision,
                }));
                assert.equal(activeRoute?.standby?.relayId, candidate.relayId,
                  'the effective B interval must commit atomically with the B packet');
                await qualifyUntil(async () => {
                  const received = await recipientHistory.conversation({ peerId: sender.local.profileId });
                  return received.items?.find(item => item.messageId === autoQueued.messageId);
                }, 'The automatic exact B packet did not reach the recipient', 30_000);
                await qualifyUntil(async () => {
                  const accepted = await senderHistory.conversation({ peerId });
                  return accepted.items?.find(item => item.messageId === autoQueued.messageId && item.deliveryStatus === 'device-delivered');
                }, 'The automatic exact B receipt did not settle', 12_000);
                autoStandbyHistoryMessages.push({ messageId: autoQueued.messageId, text: autoText });
                console.error('EAR15_EXACT_AUTO_B_FROM_GUARDED_LOOKUP_TIMEOUT');
                const recoveredBText = 'Fresh text remains on B after one authenticated A success';
                const firstA = await senderHistory.conversation({ peerId });
                const afterB = await senderHistory.relayDiagnostics({ peerId, token: firstA.draftToken }, requireCurrent);
                const afterBTarget = await senderHistory.listStandbySendTarget({ peerId, token: firstA.sendToken }, requireCurrent);
                console.error(`EAR15_EXACT_AFTER_B availability=${afterB.availability} issue=${afterB.issue ?? 'none'} readiness=${afterB.newTextReadiness?.existing} primary=${afterB.newTextReadiness?.primary} standby=${afterBTarget.status} primaryLeaseRemainingMs=${(observations.get(sender)?.expiresAtMs ?? 0) - clock()}`);
                const firstAResult = await senderHistory.sendConversation({ peerId, token: firstA.sendToken, text: recoveredBText });
                assert.equal(firstAResult?.status, 'queued', JSON.stringify(firstAResult));
                assert.ok(await sender.storage.transaction(tx => readStandbyPacketDigest(tx,
                  { envelopeId: firstAResult.messageId, senderProfileId: sender.local.profileId,
                    senderDeviceId: sender.local.deviceId, recipientProfileId: peerId, recipientDeviceId: recipient.local.deviceId })),
                'one authenticated A success must not end the B interval');
                await qualifyUntil(async () => {
                  const accepted = await senderHistory.conversation({ peerId });
                  return accepted.items?.find(item => item.messageId === firstAResult.messageId && item.deliveryStatus === 'device-delivered');
                }, 'The first recovery-interval B packet did not get a device receipt', 15_000);
                autoStandbyHistoryMessages.push({ messageId: firstAResult.messageId, text: recoveredBText });
                const firstObservedAt = performance.now();
                const returnOutage = path.join(temporary, 'relay-offline');
                writeFileSync(returnOutage, 'A is unavailable before the second return observation');
                await delay(30_100, undefined, { signal });
                assert.ok(performance.now() - firstObservedAt >= 30_000, 'return observations must be separated in real time');
                const returnedText = 'Fresh text stays on B without a second authenticated A observation';
                const secondA = await senderHistory.conversation({ peerId });
                const returned = await senderHistory.sendConversation({ peerId, token: secondA.sendToken, text: returnedText });
                assert.equal(returned?.status, 'queued', JSON.stringify(returned));
                assert.ok(await sender.storage.transaction(tx => readStandbyPacketDigest(tx,
                  { envelopeId: returned.messageId, senderProfileId: sender.local.profileId,
                    senderDeviceId: sender.local.deviceId, recipientProfileId: peerId, recipientDeviceId: recipient.local.deviceId })),
                'a failed second A observation must keep new text on B');
                await qualifyUntil(async () => {
                  const accepted = await senderHistory.conversation({ peerId });
                  return accepted.items?.find(item => item.messageId === returned.messageId && item.deliveryStatus === 'device-delivered');
                }, 'The later B packet did not get a device receipt', 15_000);
                assert.equal((await sender.storage.transaction(tx => readActiveAutoRoute(tx, {
                  profileId: sender.local.profileId, peerId, friendSinceMs: activePair.friendSinceMs,
                  pairRevision: activePair.revision,
                })))?.standby?.relayId, candidate.relayId, 'the B interval stays durable without second A proof');
                autoStandbyHistoryMessages.push({ messageId: returned.messageId, text: returnedText });
                unlinkSync(returnOutage);
                const offlineHit = path.join(temporary, 'offline-hit');
                if (existsSync(offlineHit)) unlinkSync(offlineHit);
                console.error('EAR15_EXACT_AUTO_STAYS_B_WITHOUT_TWO_AUTHENTICATED_A_OBSERVATIONS');
              }
              const addressFor = messageId => ({ envelopeId: messageId, senderProfileId: sender.local.profileId,
                senderDeviceId: sender.local.deviceId, recipientProfileId: recipient.local.profileId,
                recipientDeviceId: recipient.local.deviceId });
              const packet = messageId => sender.storage.transaction(tx => tx.getOutgoing(addressFor(messageId)));
              const original = await packet(historyMessage.messageId);
              assert.match(original.receiptDigest, /^[a-f0-9]{64}$/);
              const outage = path.join(temporary, 'relay-offline');
              writeFileSync(outage, 'A is unavailable during B delivery');
              await assert.rejects(() => openRelayMailbox({ origin: route.origin, expected: { ...sender.expected, scopes: 4 | 8 }, signal,
                openTLS, signChallenge: challenge => sender.devices.signRelayChallenge({ ...challenge, clock }) }));
              if (!exactAutoStandby) assert.equal(existsSync(path.join(temporary, 'offline-hit')), true,
                'Selected A refused an actual authentication attempt');
              const primaryExpiry = Math.max(observations.get(sender)?.expiresAtMs, observations.get(recipient)?.expiresAtMs);
              assert.ok(Number.isSafeInteger(primaryExpiry) && primaryExpiry - clock() < 42_000);
              const reserveStart = Math.max(primaryExpiry, privateOffer.rendezvous.expiresAtMs) + 10;
              await Promise.all([senderHistory.close(), recipientHistory.close()]);
              if (reserveStart > clock()) await delay(reserveStart - clock(), undefined, { signal });
              assert.ok(clock() > primaryExpiry && clock() > privateOffer.rendezvous.expiresAtMs,
                'Both original A leases and the B invitation must have actually expired');
              sender.storage = sender.open('open');
              recipient.storage = recipient.open('open');
              senderHistory = createHistory(sender, createActions(sender));
              recipientHistory = createHistory(recipient, createActions(recipient));
              standbySender = standbyPorts.get(sender);
              standbyRecipient = standbyPorts.get(recipient);
              const senderScope = { ...io(sender, recipient), deviceId: sender.local.deviceId };
              const recipientScope = { ...io(recipient, sender), deviceId: recipient.local.deviceId };
              assert.deepEqual(await candidatePorts.get(sender).list(senderScope), [], 'Reopened client has no live A candidate');
              assert.deepEqual(await candidatePorts.get(recipient).list(recipientScope), []);
              if (exactAutoStandby) {
                assert.deepEqual(await packet(historyMessage.messageId), original);
                assert.deepEqual((await selectedRoute()).route, route,
                  'Automatic B delivery must retain the saved A route after a cold reopen');
                assert.equal(existsSync(outage), true);
                unlinkSync(outage);
              } else if (normalStandby) {
                const peerId = recipient.local.profileId;
                assert.deepEqual(await packet(historyMessage.messageId), original);
                await qualifyUntil(() => sendChoice(senderHistory, peerId), 'Reopened History lost its signed B standby target');
                const diagnosticView = await senderHistory.conversation({ peerId });
                const diagnostic = await senderHistory.relayDiagnostics({ peerId, token: diagnosticView.draftToken }, requireCurrent);
                assert.equal(diagnostic.status, 'ready');
                assert.equal(diagnostic.currentRoute, route.origin);
                assert.equal(diagnostic.backupRoute, candidate.origin);
                assert.equal(diagnostic.availability, 'unverified');
                assert.equal(diagnostic.roundTripMs, null);
                console.error('NORMAL_PAW_STANDBY_DIAGNOSTICS_READY');
                const choice = await senderHistory.listStandbySendTarget({ peerId, token: diagnosticView.sendToken }, requireCurrent);
                assert.deepEqual(Object.keys(choice).sort(), ['label', 'status', 'token']);
                assert.equal(choice.label, new URL(candidate.origin).host);
                if (autoStandby) {
                  assert.equal(choice.status, 'ready');
                  assert.equal(approvals[0].peerDeviceId, recipient.local.deviceId);
                  assert.equal(approvals[1].peerDeviceId, sender.local.deviceId);
                  assert.equal(existsSync(outage), true);
                  assert.equal(existsSync(path.join(temporary, 'offline-hit')), true);
                  const decision = selectTestRoute({
                    routes: [
                      { id: route.relayId, compatible: true, identityVerified: true, authorized: false, health: 'down', queue: 'ready' },
                      { id: candidate.relayId, compatible: true, identityVerified: true, authorized: true, health: 'healthy',
                        queue: 'ready', storage: 'persistent', delivery: 'reliable' },
                    ],
                    preferredId: route.relayId, previous: { selectedId: route.relayId }, nowMs: Math.floor(performance.now()),
                  });
                  assert.equal(decision.selectedId, candidate.relayId, 'Test-only selection must choose exact authorized B for new text');
                  assert.deepEqual((await selectedRoute()).route, route, 'Test-only selection must not write the stored A preference');
                  console.error('EAR15_TEST_ONLY_SELECTED_B_AFTER_A_DOWN');
                }
                const text = 'Fresh protected Paw History message on signed standby Relay B';
                assert.deepEqual(await senderHistory.sendStandbyText({ peerId, token: choice.token, text }, () => false), { status: 'locked' });
                const queued = await senderHistory.sendStandbyText({ peerId, token: choice.token, text }, requireCurrent);
                assert.equal(queued.status, 'queued', JSON.stringify(queued));
                assert.match(queued.messageId, /^[0-9a-f]{64}$/);
                assert.notEqual(queued.messageId, historyMessage.messageId);
                const staged = await packet(queued.messageId);
                assert.ok(Buffer.isBuffer(staged.ciphertext));
                await recipientHistory.resumeOutbox();
                const sent = await senderHistory.conversation({ peerId });
                assert.match(sent.deliveryToken, /^[a-f0-9]{32}$/);
                let delivery;
                let found;
                try {
                  found = await qualifyUntil(async () => {
                    const accepted = await senderHistory.deliveryStatuses({ peerId, token: sent.deliveryToken, messageIds: [queued.messageId] });
                    const received = await recipientHistory.conversation({ peerId: sender.local.profileId });
                    const item = accepted.items?.find(item => item.messageId === queued.messageId);
                    const inbound = received.items?.find(item => item.messageId === queued.messageId && item.text === text);
                    delivery = { query: accepted.status, status: item?.deliveryStatus, received: !!inbound };
                    return item?.deliveryStatus === 'device-delivered' && inbound;
                  }, 'Normal protected History workers did not settle the B packet', 24_000);
                } catch (error) {
                  const stored = await packet(queued.messageId);
                  throw new Error(`${error.message}: ${JSON.stringify(delivery)}, saved receipt=${!!stored.receiptDigest}`);
                }
                assert.equal(found.text, text);
                const delivered = await packet(queued.messageId);
                assert.match(delivered.receiptDigest, /^[0-9a-f]{64}$/);
                assert.deepEqual(delivered.ciphertext, staged.ciphertext);
                assert.deepEqual(await packet(historyMessage.messageId), original);
                assert.deepEqual((await selectedRoute()).route, route);
                assert.equal(existsSync(outage), true);
                unlinkSync(outage);
                if (autoStandby) {
                  assert.ok(clock() > primaryExpiry, 'A transport recovered without renewing its expired signed authorization');
                  const stillReady = await sendChoice(senderHistory, peerId);
                  assert.ok(stillReady, 'B must remain independently authorized after A transport recovers');
                  const decision = selectTestRoute({
                    routes: [
                      { id: route.relayId, compatible: true, identityVerified: true, authorized: false, health: 'healthy',
                        queue: 'ready' },
                      { id: candidate.relayId, compatible: true, identityVerified: true, authorized: true, health: 'healthy',
                        queue: 'ready', storage: 'persistent', delivery: 'reliable' },
                    ],
                    preferredId: route.relayId, previous: { selectedId: candidate.relayId }, nowMs: Math.floor(performance.now()),
                  });
                  assert.equal(decision.selectedId, candidate.relayId, 'Recovered transport must not revive stale A authorization');
                  assert.deepEqual((await selectedRoute()).route, route, 'Stored A preference must remain unchanged after recovery');
                  console.error('EAR15_TEST_ONLY_STALE_A_RECOVERY_DENIED');
                }
                standbyHistoryMessage = { messageId: queued.messageId, text };
                console.error('NORMAL_PAW_STANDBY_HISTORY_READY');
              } else {
              assert.equal(await standbySender.listSendTarget({ ...senderScope, friendSinceMs: 1, pairRevision: 1 }), null,
                'The fixture support predicate alone never exposes a visible send target');
              assert.deepEqual(await standbySender.send({ ...senderScope, route: candidate, ...historyMessage }), { status: 'unavailable' },
                'An already delivered A message cannot be staged on B');
              assert.deepEqual(await packet(historyMessage.messageId), original);
              const reopenedSend = { ...senderScope, route: candidate, ...standbyMessage };
              assert.deepEqual(await standbySender.send(reopenedSend), { status: 'staged' }, 'Fixture dropped the first B submit reply');
              const prepared = await packet(standbyMessage.messageId);
              assert.equal(prepared.receiptDigest, null);
              const retry = await processRelayOutboxPage({ storage: sender.storage,
                local: { profileId: sender.local.profileId, deviceId: sender.local.deviceId }, signal, mayProceed: requireCurrent, now: clock,
                resolveRoute: (address, operationSignal) => deliveryPorts.get(sender).outbox.resolveRoute(address, operationSignal, senderScope) });
              assert.equal(retry.accepted, 1, JSON.stringify(retry));
              assert.deepEqual(await packet(standbyMessage.messageId), prepared, 'Retry must use the exact B-bound ciphertext');
              const events = [];
              const subscriptions = [[recipient, recipientScope], [sender, senderScope]].map(([party, scope]) => {
                const controller = new AbortController();
                const worker = createRelayInboxWorker({ local: { profileId: party.local.profileId, deviceId: party.local.deviceId },
                  mayRead: () => !controller.signal.aborted, resolvePeer: async () => assert.fail('Primary resolver on a B-bound route'),
                  onTextCommitted(kind, notification) { events.push({ party, kind, notification }); } });
                const unsubscribe = deliveryPorts.get(party).inbox.subscribeRoutes({ ...scope, signal: controller.signal,
                  replaceRoutes: routes => worker.replaceRoutes(routes) });
                return async () => { controller.abort(); unsubscribe(); await worker.stop(); };
              });
              try {
                const deadline = clock() + 8_000;
                while (!events.some(item => item.party === sender && item.kind === 'friends-device-receipt')) {
                  assert.ok(clock() < deadline, 'Same-TLS supervisor did not save the second-page text and its reverse receipt');
                  await delay(50, undefined, { signal });
                }
                assert.equal(events.filter(item => item.party === recipient && item.notification?.messageId === standbyMessage.messageId).length, 1);
              } finally { await Promise.all(subscriptions.map(stop => stop())); }
              const delivered = await packet(standbyMessage.messageId);
              assert.match(delivered.receiptDigest, /^[a-f0-9]{64}$/);
              assert.deepEqual(delivered.ciphertext, prepared.ciphertext);
              assert.deepEqual(await packet(historyMessage.messageId), original, 'B receipt must not modify the earlier A result');
              const priorOpens = candidateAuthenticatedOpens;
              standbyFeatureAllowed = false;
              assert.deepEqual(await standbySender.send(reopenedSend), { status: 'unavailable' });
              assert.deepEqual(await standbyRecipient.receive(recipientScope), { status: 'unavailable' });
              standbyFeatureAllowed = true;
              assert.deepEqual(await standbySender.send({ ...reopenedSend, route }), { status: 'unavailable' });
              for (const enabled of [false, true]) {
                assert.equal(await recipient.storage.transaction(tx => setFriendsRelayAutoAddFromTransaction(tx, recipient.local.profileId, enabled)),
                  'updated');
                assert.deepEqual(await standbyRecipient.receive(recipientScope), { status: 'unavailable' },
                  'An opt-out permanently fences the saved approval even after opt-in');
              }
              const senderAdmission = new FriendsRelayAdmissions({ storage: sender.storage, profileId: sender.local.profileId, clock });
              const candidateGrant = await senderAdmission.read({ relayId: candidate.relayId, deviceId: sender.local.deviceId });
              assert.equal((await senderAdmission.retire({ result: candidateGrant.result, expectedRevision: candidateGrant.revision,
                requireCurrent })).status, 'retired');
              assert.deepEqual(await standbySender.send(reopenedSend), { status: 'unavailable' }, 'A retired B grant cannot retain routing');
              assert.equal(candidateAuthenticatedOpens, priorOpens, 'A stale scope may not hand any credentials to B');
              assert.equal(existsSync(outage), true);
              unlinkSync(outage);
              const page = await recipientHistory.conversation({ peerId: sender.local.profileId });
              assert.equal(page.items.filter(item => item.messageId === standbyMessage.messageId && item.text === standbyMessage.text).length, 1);
              standbyHistoryMessage = standbyMessage;
              }
            }
          }
        }
      } else {
        directDigest = await directNativeExchange({ api, sender, recipient, route, signal, openTLS, revoke, activate });
      }
    }
  } finally {
    await recipientUI?.dispose();
    await Promise.all([senderHistory.close(), recipientHistory.close()]);
  }

  for (const [party, peer] of [[sender, recipient], [recipient, sender]]) {
    party.storage = party.open('open');
    const pairs = new FriendsPairStore({ storage: party.storage, localProfileId: party.local.profileId });
    const snapshot = await pairs.readPair(party.local.profileId, peer.local.profileId);
    assert.equal(snapshot.peerRoot, peer.root.profileKey);
    if (revokeConsent && !selectionRevocation && party === recipient) {
      assert.equal(snapshot.pair.friendSinceMs, null);
      assert.equal(snapshot.pair.blocked, true);
    } else {
      assert.ok(snapshot.pair.friendSinceMs > 0, 'accepted friendship must survive closing and reopening storage');
      assert.equal(snapshot.pair.blocked, false);
      assert.deepEqual(snapshot.pair.requests.map(row => [row.requestId, row.status]), [[requestId, 'accepted']]);
    }
  }
  const receipt = settledResolution ?? await resolutionState();
  assert.match(receipt?.digest ?? '', /^[a-f0-9]{64}$/);
  assert.equal(receipt.acknowledged, true);
  if (historyMessage) {
    for (const [party, peer] of [[sender, recipient], [recipient, sender]]) {
      const history = openNativeHistory(party);
      try {
        const page = await history.conversation({ peerId: peer.local.profileId });
        assert.equal(page.status, 'ready');
        const messages = [historyMessage, ...autoStandbyHistoryMessages,
          ...(standbyHistoryMessage ? [standbyHistoryMessage] : [])];
        assert.equal(page.items.length, messages.length);
        for (const message of messages) {
          const item = page.items.find(row => row.messageId === message.messageId);
          assert.ok(item);
          assert.equal(item.text, message.text);
          if (attachment) assert.deepEqual(item.attachment, attachment.metadata);
          if (party === sender) assert.equal(item.deliveryStatus, 'device-delivered');
        }
      } finally {
        await history.close();
      }
    }
  }
  if (historyInteractive) {
    assert.deepEqual(await readInteractiveReceipts(authoredInteractive), interactiveReceipts);
    for (const [party, peer] of [[sender, recipient], [recipient, sender]]) {
      const history = openNativeHistory(party, { interactiveHistoryLimits: interactiveLimits.journal });
      try {
        const page = await history.conversation({ peerId: peer.local.profileId });
        assert.equal(page.status, 'ready');
        assert.equal(page.items.length, 2);
        const poll = page.items.find(item => item.text === pollTitle)?.interactive;
        assert.equal(poll?.status, 'closed');
        assert.deepEqual(poll.tally.options.map(option => option.votes), [0, 1]);
        const checklist = page.items.find(item => item.text === checklistTitle)?.interactive;
        assert.deepEqual(checklist?.items.map(item => item.mark), ['checked', 'unchecked']);
      } finally {
        await history.close();
      }
    }
  }
  if (recipientUI) {
    assert.ok(historyMessage);
    await recipientUI.read(historyMessage);
  }
  return { resolutionDigest: receipt.digest, directDigest, ...(recipientUI && { twoSidedPaw: true }), ...(attachment && { attachmentBytes: attachment.metadata.bytes }),
    ...(historyInteractive && { interactiveObjects: 2, interactiveReceipts }),
    ...(lifecycleResult && { lifecycleControl: lifecycleResult }) };
}

function recipientUIRunner({fixture, route, sender, recipient, signal}) {
  const script = path.join(__dirname, 'paw-recipient-two-sided-window.cjs');
  let active;
  function launch(mode, message, peerProof, expectedPresenceAtMs) {
    assert.equal(active, undefined);
    signal.throwIfAborted();
    const control = path.join(temporary, 'paw-window-' + randomBytes(8).toString('hex') + '.json');
    const payload = {
      mode, partyProfileDirectory:recipient.partyProfileDirectory, peerProfileId:sender.local.profileId, peerDeviceId:sender.local.deviceId,
      ownProfileId:recipient.local.profileId, ownDeviceId:recipient.local.deviceId,
      ...(message && { text:message.text, historyMessageId:message.messageId }),
      ...(expectedPresenceAtMs && { expectedPresenceAtMs }),
      tls:{dialOrigin:fixture.origin, certPem:fixture.certPem, origin:route.origin, pin:route.tlsFingerprint},
      ...(mode === 'accept' && { seed:{
        rootKey:fixture.recipientAuthority.rootKey, deviceKey:fixture.recipient.deviceKey,
        roster:fixture.recipientAuthority.roster, storageKey:fixture.recipientStorageKey, peerProof, peerRoot:sender.root.profileKey,
      } }),
    };
    const child = spawn(process.execPath, [script], { windowsHide:true, stdio:['pipe','pipe','pipe'],
      env:{...process.env, PAWTALK_TWO_SIDED_WINDOW_CONTROL:control} });
    child.stdin.end(JSON.stringify(payload));
    const trace = [];
    child.stderr.on('data', data => {
      trace.push(data.toString('utf8'));
      if (trace.length>40) trace.shift();
    });
    let markerSeen = false;
    let stopAllowed = mode !== 'accept';
    const expected = mode === 'accept' ? 'PAW_RECIPIENT_ACCEPTED_UI' :
      mode === 'presence' ? 'PAW_RECIPIENT_PRESENCE_UI' : 'PAW_RECIPIENT_HISTORY_UI';
    let markerAccept;
    let markerReject;
    const marker = new Promise((resolve, reject) => { markerAccept=resolve; markerReject=reject; });
    const lines = createInterface({input:child.stdout,crlfDelay:Infinity});
    lines.on('line', line => {
      if (line===expected) {
        markerSeen=true;
        markerAccept();
      }
    });
    const abort = () => child.kill();
    signal.addEventListener('abort',abort,{once:true});
    const closed = new Promise((resolve,reject) => {
      child.once('error', reject);
      child.once('close', (code) => {
        signal.removeEventListener('abort',abort);
        const error = new Error('Recipient window mode ' + mode + ' exit=' + code + ' marker=' + markerSeen + '\n' + trace.join(''));
        if (code===0 && markerSeen && stopAllowed) resolve();
        else reject(error);
        if (!markerSeen) markerReject(error);
      });
    });
    closed.catch(()=>{});
    return {marker,closed,abort, close(){ stopAllowed=true; writeFileSync(control + '.close', '1', {flag:'wx'}); return closed; }};
  }
  return {
    async start(){
      const peerProof = await recipient.rosters.readStoredProof({localProfileId:recipient.local.profileId,
        pinnedRoot:sender.root.profileKey,nowMs:clock()});
      assert.ok(peerProof, 'Missing the verified checkpoint committed by the actual incoming first-contact worker');
      active=launch('accept',undefined,peerProof);
      await active.marker;
    },
    async progress(){ await Promise.race([active.closed.then(()=>assert.fail('Recipient closed before sender accepted the request')),delay(50,undefined,{signal})]); },
    async close(){ await active.close(); active=undefined; },
    async dispose(){
      if (active) {
        active.abort();
        await active.closed.catch(()=>{});
        active=undefined;
      }
    },
    async read(message){ const child=launch('read', message); await child.marker; await child.closed; },
    async presence(expectedPresenceAtMs){ const child=launch('presence', undefined, undefined, expectedPresenceAtMs);
      await child.marker; await child.closed; },
  };
}
async function exercise(fixture, api, native, { afterAccepted } = {}) {
  const signal = AbortSignal.timeout(process.env.PAWTALK_QUALIFY_INTERACTIVE_SIBLING === '1' ? 200_000 :
    qualifyLifecycleFreshness || qualifyPeerClosure ||
    process.env.PAWTALK_QUALIFY_FIRST_CONTACT_OWN_BOOTSTRAP === '1' ||
    qualifyPaw && process.env.PAWTALK_TEST_CONTACT_AGGREGATE_JOINED === '1' ? 120_000 :
    qualifyPaw || fixture.historyProfile || process.env.PAWTALK_QUALIFY_TEXT_RETRY === '1' ||
      process.env.PAWTALK_QUALIFY_TEXT_MUTATION === '1' || process.env.PAWTALK_QUALIFY_SHARED_PINS === '1' ? 85_000
    : (fixture.historyFiles || fixture.historyInteractive || fixture.historyFanout || fixture.retryResolution)
      ? 45_000 : fixture.historyRecovery ? 30_000 : 20_000);
  const parties = [];
  let mailbox;
  let receiver;
  try {
    const sender = await firstContactParty(fixture, 'sender', api, native);
    parties.push(sender);
    const recipient = await firstContactParty(fixture, 'recipient', api, native);
    parties.push(recipient);
    const { relayId, generationId, fingerprint } = fixture.recipient.expected;
    const route = { origin: publicOrigin, relayId, generationId, tlsFingerprint: fingerprint };
    const openTLS = fixtureTLS(fixture, publicOrigin, fingerprint, { pinOnly: true });
    if (fixture.historyFanout) {
      const { runNativeTextFanout } = require('./dm-friends-fanout-relay-native.cjs');
      const sibling = await firstContactParty(fixture, 'sibling', api, native);
      parties.push(sibling);
      assert.equal(sibling.local.profileId, recipient.local.profileId);
      assert.notEqual(sibling.local.deviceId, recipient.local.deviceId);
      return await runNativeTextFanout({ api, fixture, sender, recipients: [recipient, sibling], route, signal,
        openTLS, openNativeHistory, clock, interactiveLimits });
    }
    const createReceiver = ordinaryPreKeys => createNativeFriendsFirstContactReceiver({
      identity: recipient.identity, devices: recipient.devices, rosters: recipient.rosters,
      storage: recipient.storage, profileId: recipient.local.profileId, api, signal, requireCurrent, policy, maximumRequests,
      authorizePending: () => true, clock, openTLS, ordinaryPreKeys,
    });
    receiver = await createReceiver({ lifetimeMs: 120_000, pairsPerRelay: 1 });
    assert.ok(receiver);
    assert.equal((await receiver.poll()).committed, 0);
    await receiver.close();
    receiver = undefined;
    mailbox = await openRelayMailbox({ origin: publicOrigin, expected: fixture.recipient.expected, signal, openTLS,
      signChallenge: challenge => recipient.devices.signRelayChallenge({ ...challenge, clock }) });
    const issued = await mailbox.issueFriendCode(randomBytes(32).toString('hex'));
    const expiresAtMs = Math.min(clock() + 5 * 60_000, issued.expiresAtMs);
    assert.ok(expiresAtMs > clock() + fixture.requestTTLMillis, 'the card must outlive the Relay request TTL');
    const card = await recipient.identity.issuePrivateContactCard({ expectedProfileId: recipient.local.profileId, selectedRoutes: [route],
      purpose: 'friend-request', expiresAtMs, maxLifetimeMs: contactCardLifetimeMs, clock,
      readRouteDisclosure: () => ({ profileId: recipient.local.profileId, observedAtMs: clock(),
        routes: [{ route, disclose: true, use: true, validUntilMs: expiresAtMs }] }) });
    assert.equal(card.status, 'issued-card');
    const scope = () => ({ profileId: sender.local.profileId, localDeviceId: sender.local.deviceId,
      storage: sender.storage, signal, requireCurrent });
    const dependencies = { identity: sender.identity, devices: sender.devices, rosters: sender.rosters, clock, openTLS };
    let requestId;
    if (qualifyPaw) {
      await sender.storage.close();
      const { queueThroughPawWindow } = require('./paw-first-trust-window.cjs');
      requestId = await queueThroughPawWindow({ sender, peerId: recipient.local.profileId, peerRoot: recipient.root.profileKey,
        route, text: serializeContactCard(card.card), friendCode: issued.friendCode,
        resolveAdmission: createNativeFriendsTargetLookup(dependencies) });
      sender.storage = sender.open('open');
    } else {
      const selection = new FriendsRelaySelections({ storage: sender.storage, localProfileId: sender.local.profileId });
      assert.equal((await selection.select({ localDeviceId: sender.local.deviceId, peerProfileId: recipient.local.profileId,
        route, expectedRevision: 0, requireCurrent })).status, 'selected');
      const dispatch = createFriendsFirstContactDispatch({ identity: sender.identity,
        resolveAdmission: createNativeFriendsTargetLookup(dependencies), readOwnDevice: profileId => sender.devices.get(profileId), now: clock });
      const preview = await dispatch.preview({ scope: scope(), text: serializeContactCard(card.card), friendCode: issued.friendCode, requireCurrent });
      assert.equal(preview.status, 'ready');
      const queued = await dispatch.queue({ scope: scope(), draft: preview.draft, requireCurrent, signal });
      assert.equal(queued.status, 'queued');
      requestId = queued.requestId;
    }
    const [intent] = await listFirstContactIntents({ storage: sender.storage, localProfileId: sender.local.profileId });
    assert.equal(intent.requestId, requestId);
    assert.ok(intent.expiresAtMs <= clock() + fixture.requestTTLMillis);
    assert.ok(intent.expiresAtMs < expiresAtMs, 'the durable request expires before its card');
    const worker = async () => {
      const current = await createNativeFriendsFirstContactWorker({ ...dependencies, api, storage: sender.storage,
        profileId: sender.local.profileId, signal, requireCurrent, policy, maximumRequests });
      assert.ok(current, 'native sender needs its original protected Signal registration');
      return current;
    };
    await assert.rejects((await worker()).resume({ requestId, signal }), error => typeof error?.code === 'string');
    assert.equal((await listFirstContactIntents({ storage: sender.storage, localProfileId: sender.local.profileId })).length, 1);
    const locator = { direction: 'outgoing', localProfileId: sender.local.profileId, localDeviceId: sender.local.deviceId,
      peerProfileId: recipient.local.profileId, requestId };
    const prepared = await loadFirstContactReturn({ storage: sender.storage, nowMs: clock(), ...locator });
    assert.ok(prepared, 'sender needs the protected return context committed before the lost response');
    await sender.storage.close();
    sender.storage = sender.open('open');
    await assertProtectedSignalIdentity(api, sender);
    assert.deepEqual(await loadFirstContactReturn({ storage: sender.storage, nowMs: clock(), ...locator }), prepared);
    const resend = await (await worker()).resume({ requestId, signal });
    assert.equal(resend.status, 'relay-accepted');
    assert.deepEqual(await listFirstContactIntents({ storage: sender.storage, localProfileId: sender.local.profileId }), []);
    const address = { senderId: sender.local.profileId, requestId };
    const pending = { items: [{ ...address, expiresAtMs: resend.expiresAtMs }], nextCursor: null };
    assert.deepEqual(await mailbox.pendingFriendRequests(), pending);
    receiver = await createReceiver();
    assert.ok(receiver);
    assert.equal((await receiver.poll()).committed, 1);
    // The fixture dropped the first acknowledgement before the server saw it.
    assert.deepEqual(await mailbox.pendingFriendRequests(), pending);
    const readReceipt = () => loadFirstContactReceipt({ storage: recipient.storage, localProfileId: recipient.local.profileId,
      localDeviceId: recipient.local.deviceId, senderProfileId: sender.local.profileId, requestId });
    const receipt = await readReceipt();
    assert.match(receipt?.digest ?? '', /^[a-f0-9]{64}$/);
    await receiver.close();
    receiver = undefined;
    await recipient.storage.close();
    recipient.storage = recipient.open('open');
    await assertProtectedSignalIdentity(api, recipient);
    assert.deepEqual(await readReceipt(), receipt);
    receiver = await createReceiver();
    assert.ok(receiver);
    assert.equal((await receiver.poll()).committed, 0);
    assert.deepEqual(await readReceipt(), receipt);
    const pairs = new FriendsPairStore({ storage: recipient.storage, localProfileId: recipient.local.profileId });
    const accepted = await pairs.readPair(recipient.local.profileId, sender.local.profileId);
    assert.equal(accepted.peerRoot, sender.root.profileKey);
    assert.equal(accepted.pair.requests.length, 1);
    assert.equal(accepted.pair.requests[0].requestId, requestId);
    assert.equal(accepted.pair.requests[0].status, 'pending');
    assert.deepEqual(await mailbox.pendingFriendRequests(), { items: [], nextCursor: null });
    await receiver.close();
    receiver = undefined;
    mailbox.close();
    mailbox = undefined;
    const returnSelectionMode = process.env.PAWTALK_TEST_FIRST_ACCEPTED_RELAY_MODE;
    if (fixture.bilateralConsent || returnSelectionMode) {
      const { profileId: localProfileId, deviceId: localDeviceId } = recipient.local;
      const slot = { localDeviceId, peerProfileId: sender.local.profileId };
      const recipientChoices = new FriendsRelaySelections({ storage: recipient.storage, localProfileId });
      assert.deepEqual(await recipientChoices.read(slot), { localProfileId, ...slot, revision: 0, route: null });
      if (returnSelectionMode === 'opt-out') {
        assert.equal(await recipient.storage.transaction(tx => setFriendsRelayAutoAddFromTransaction(tx, localProfileId, false)), 'updated');
      } else if (returnSelectionMode === 'removed') {
        assert.equal((await recipientChoices.select({ ...slot, route, expectedRevision: 0, requireCurrent })).status, 'selected');
        assert.equal((await recipientChoices.revoke({ ...slot, expectedRevision: 1, requireCurrent })).status, 'revoked');
      } else assert.equal(returnSelectionMode, undefined);
    }
    const exchange = await acceptNativeRequest({ api, sender, recipient, route, requestId, signal, openTLS,
      bilateralConsent: fixture.bilateralConsent, revokeConsent: fixture.revokeConsent, historyDirect: fixture.historyDirect,
      selectionRevocation: fixture.selectionRevocation, historyRecovery: fixture.historyRecovery, historyFiles: fixture.historyFiles,
      recoverAfterExpiry: fixture.recoverAfterExpiry,
      historyInteractive: fixture.historyInteractive, historyProfile: fixture.historyProfile, clockAdvanceMs: fixture.clockAdvanceMs,
            returnSelectionMode, candidateRelay: fixture.candidateRelay,
      ...(qualifyPaw && { recipientUI: recipientUIRunner({fixture, route, sender, recipient, signal}) }) });
    if (afterAccepted) {
      for (const party of [sender, recipient]) {
        await party.storage.close();
        party.storage = party.open('open');
      }
      let sibling;
      if (process.env.PAWTALK_QUALIFY_FIRST_CONTACT_OWN_BOOTSTRAP === '1') {
        sibling = await firstContactParty(fixture, 'sibling', api, native);
        parties.push(sibling);
        assert.equal(sibling.local.profileId, recipient.local.profileId);
        assert.notEqual(sibling.local.deviceId, recipient.local.deviceId);
      }
      await afterAccepted({ fixture, api, native, sender, recipient, route,
        requestId, signal, openTLS, exchange, clock, sibling });
    }
    return { requestId, receiptDigest: receipt.digest, ...exchange };
  } finally {
    mailbox?.close();
    try { await receiver?.close(); } finally {
      await Promise.allSettled(parties.map(async party => {
        try { await party.storage.close(); } finally { party.storageKey.fill(0); }
      }));
    }
  }
}

async function exchangePostAcceptRendezvous({ api, sender, recipient, carrierRoute, carrierTLS, candidateRoom,
  senderChoice, signal, current }) {
  const at = clock();
  const address = { senderProfileId: sender.local.profileId, senderDeviceId: sender.local.deviceId,
    recipientProfileId: recipient.local.profileId, recipientDeviceId: recipient.local.deviceId,
    envelopeId: randomBytes(32).toString('hex') };
  const rows = await sender.storage.transaction(tx => listFriendsDirectRoutesFromTransaction(tx, {
    localProfileId: sender.local.profileId, nowMs: at }));
  const matching = rows.filter(row => row.active && row.direct?.context?.peerProfileId === recipient.local.profileId &&
    row.direct.context.peerDeviceId === recipient.local.deviceId && row.route.relayId === carrierRoute.relayId &&
    row.route.generationId === carrierRoute.generationId);
  assert.equal(matching.length, 1, 'the old E2EE carrier needs one current bilateral Friends route');
  const [record] = matching;
  const carrier = nativeInteractiveScope({ context: record.direct.context, routeBinding: {
    digest: record.digest, sendRevision: record.active.sendRevision,
    receiveRevision: record.active.receiveRevision } }, true);
  assert.ok(carrier?.recipientAuthorization);
  const episode = acceptedFriendsEpisode((await new FriendsPairStore({ storage: sender.storage,
    localProfileId: sender.local.profileId }).readPair(sender.local.profileId, recipient.local.profileId)).pair,
  sender.local.profileId, recipient.local.profileId);
  assert.match(episode ?? '', /^[a-f0-9]{64}$/);
  const { createNativeFriendsDirectMessaging } = require('../electron/friends-native-direct-messaging.cjs');
  async function stockIssuer() {
    const consent = createFriendsNativeConsentProvider({ credentials: sender.credentials,
      friendsIdentity: sender.identity, now: clock, openTLS: carrierTLS, trackRevocations: true });
    const direct = createNativeFriendsDirectMessaging({ api, devices: sender.devices, consent,
      textTTL: 15_000, enableTemporaryPostAcceptCarrier: true, clock });
    assert.equal(await direct.acceptedConsent.onActiveSnapshot({ snapshot: {
      ...record.active, context: record.direct.context, binding: record.direct.binding, digest: record.digest },
    storage: sender.storage, leaseSignal: signal, requireCurrent: current }), true,
    'the stock Client must reinstall the verified carrier snapshot after restart');
    return createNativeTemporaryRendezvousSender({ api, identity: sender.identity,
      devices: sender.devices, acquireCarrier: direct.acquireTemporaryPostAcceptCarrier,
      choice: senderChoice.localChoices, clock });
  }
  let issuer = await stockIssuer();
  let sendInput = { ...senderChoice.input, carrierRoute, signal, requireCurrent: current };
  assert.deepEqual(await issuer.stage(sendInput), { status: 'queued' });
  assert.deepEqual(await issuer.stage(sendInput), { status: 'queued' },
    'the same protected Signal packet must be retained for retries');
  const outboxKey = [sender.local.profileId, sender.local.deviceId,
    recipient.local.profileId, recipient.local.deviceId].join('.');
  let prepared = await sender.storage.transaction(tx => tx.getState('friends-temp-route-outbox', outboxKey));
  const preparedBytes = Buffer.from(prepared);
  prepared.fill(0);
  await sender.storage.close();
  sender.storage = sender.open('open');
  senderChoice.input = { ...senderChoice.input, storage: sender.storage };
  prepared = await sender.storage.transaction(tx => tx.getState('friends-temp-route-outbox', outboxKey));
  assert.deepEqual(prepared, preparedBytes, 'the exact encrypted rendezvous must survive protected-store reopen');
  prepared.fill(0);
  preparedBytes.fill(0);
  issuer = await stockIssuer();
  sendInput = { ...sendInput, storage: sender.storage };
  assert.deepEqual(await issuer.submit(sendInput), { status: 'submitted' });
  const sessions = [];
  try {
    for (const party of [sender, recipient]) {
      sessions.push(await openRelayMailbox({ origin: carrierRoute.origin,
        expected: { ...party.expected, scopes: 4 | 8 }, signal, openTLS: carrierTLS,
        signChallenge: challenge => party.devices.signRelayChallenge({ ...challenge, clock }) }));
    }
    const binding = (party, peer) => createDMSignalBinding({ api, local: party.local, peer: { ...peer.local,
      publicKey: api.PublicKey.deserialize(Buffer.from(peer.signal.signalPublicKey, 'base64url')) } });
    const savedOutbox = await sender.storage.transaction(tx => tx.getState('friends-temp-route-outbox', outboxKey));
    const savedPacket = JSON.parse(savedOutbox.toString('utf8'));
    savedOutbox.fill(0);
    const issued = savedPacket.proof;
    assert.equal(issued.carrier, carrier.recipientAuthorization);
    assert.equal(issued.episodeId, episode);
    assert.deepEqual(issued.room, candidateRoom);
    const fetched = await sessions[1].fetch({ senderId: sender.local.profileId,
      senderDeviceId: sender.local.deviceId, envelopeId: issued.address.envelopeId });
    const cipher = Buffer.from(savedPacket.ciphertext, 'base64');
    try {
      assert.deepEqual(fetched.ciphertext, cipher);
      const staged = await recipient.storage.transaction(async tx => {
        const decrypted = await binding(recipient, sender)(tx).decryptMessage(issued.address, fetched.ciphertext);
        try {
          assert.equal(decodeTemporaryRouteRendezvous(decrypted)?.signature, issued.signature,
            'the recipient must decrypt the exact signed private-room control packet');
          const receiver = createTemporaryRouteRendezvousReceiver({ storage: recipient.storage,
            address: issued.address, carrier: carrier.recipientAuthorization, requireCurrent: current,
            verifyPair: async () => true, clock, whisperType: api.CiphertextMessageType.Whisper });
          return await receiver.stage(tx, issued.address, decrypted,
            createHash('sha256').update(fetched.ciphertext).digest('hex'), savedPacket.envelopeExpiresAtMs); }
        finally { decrypted.fill(0); }
      });
      assert.equal(staged?.kind, 'friends-temporary-route-rendezvous');
      const saved = await recipient.storage.transaction(tx => readCurrentTemporaryRouteRendezvousFromTransaction(tx, {
        storage: recipient.storage, address: issued.address, carrier: carrier.recipientAuthorization,
        room: candidateRoom, nowMs: clock() }));
      assert.equal(saved?.signature, issued.signature, 'recipient must recover the exact signed v2 proposal');
      return { sender: issued, recipient: saved };
    } finally { cipher.fill(0); }
  } finally {
    for (const mailbox of sessions) mailbox.close();
  }
}

async function qualifyTemporaryOwnFriendship({ room, branded, roomTLS, carrierRoute, carrierTLS, api, recipient, sibling, sender, requestId, signal }) {
  const { serverId, origin, tlsFingerprint, cutoverDigest, anchorDigest, relayId, generationId, grantId, expiresAtMs } = room;
  const community = Object.freeze({ serverId, origin, tlsFingerprint, cutoverDigest, anchorDigest });
  const current = () => !signal.aborted && clock() < Math.min(expiresAtMs, room.roster.record.expiresAtMs);
  const membership = { findJoinedFriendsLocalRelayCommunity: async wanted => wanted === serverId && current() ? community : null,
    withCurrentFriendsLocalRelayCommunity: (approved, work) => approved === community && current() ? work() : null };
  const parties = [recipient, sibling];
  const admitted = [...parties, sender];
  const other = party => party === recipient ? sibling : recipient;
  for (const party of admitted) {
    const admission = createLocalRelayEnrollmentAdmissions({ storage: party.storage, profileId: party.local.profileId,
      deviceId: party.local.deviceId, community, route: branded, clock,
      withCurrentCommunity: work => membership.withCurrentFriendsLocalRelayCommunity(community, work) });
    assert.deepEqual(await admission.save({ result: { origin, fingerprint: tlsFingerprint, relayId, generationId,
      grantId: party === sender ? room.senderGrantId : grantId, expiresAtMs,
      profileId: party.local.profileId, deviceId: party.local.deviceId },
    expectedRevision: 0, requireCurrent: current, signal }), { status: 'saved' });
  }
  const rooms = new Map();
  let postAcceptCandidate;
  for (const party of admitted) {
    const lease = await acquireTemporaryRoomRoute({ identity: party.identity, devices: party.devices, rosters: party.rosters,
      membership, storage: party.storage, profileId: party.local.profileId, deviceId: party.local.deviceId,
      serverId, expectedRosterHead: party.expected.rosterHead, signal, requireCurrent: current, openTLS: roomTLS, clock });
    assert.ok(lease, 'each enrolled Friends device must acquire its pinned temporary room');
    rooms.set(party, Object.freeze({ serverId, authorityId: lease.authorityId,
      relayId: lease.route.relayId, generationId: lease.route.generationId }));
    lease.release();
  }
  if (process.env.PAWTALK_QUALIFY_POST_ACCEPT_CANDIDATE === '1') {
    const choiceFor = (party, peer) => ({ storage: party.storage, profileId: party.local.profileId,
      deviceId: party.local.deviceId, peerId: peer.local.profileId, peerDeviceId: peer.local.deviceId,
      serverId, expected: rooms.get(party), signal, requireCurrent: current });
    const siblingChoice = createNativeTemporaryPostAcceptChoice({ identity: sibling.identity, devices: sibling.devices,
      rosters: sibling.rosters, membership, clock, openTLS: roomTLS });
    assert.equal(await siblingChoice.select({ ...choiceFor(sibling, sender), expectedRevision: 0 }), null,
      'room admission and own-device membership cannot invent a friendship before original evidence is imported');
    const selected = [];
    for (const [party, peer] of [[recipient, sender], [sender, recipient]]) {
      const localChoices = createNativeTemporaryPostAcceptChoice({ identity: party.identity, devices: party.devices,
        rosters: party.rosters, membership, clock, openTLS: roomTLS });
      const input = choiceFor(party, peer);
      const choice = await localChoices.select({ ...input, expectedRevision: 0 });
      assert.equal(choice?.episodeId, acceptedFriendsEpisode((await new FriendsPairStore({ storage: party.storage,
        localProfileId: party.local.profileId }).readPair(party.local.profileId, peer.local.profileId)).pair,
      party.local.profileId, peer.local.profileId), 'selection must retain the current signed episode');
      assert.equal((await localChoices.readCurrent(input))?.revision, 1);
      assert.equal(await localChoices.select({ ...input, expectedRevision: 0 }), null,
        'a stale user choice cannot overwrite the protected revision');
      assert.equal(await localChoices.readCurrent({ ...input,
        expected: { ...input.expected, authorityId: 'f'.repeat(64) } }), null,
      'a copied choice cannot authorize another room authority');
      let asynchronousHandoff = false;
      assert.equal(await localChoices.withCurrentHandoff(input, async () => { asynchronousHandoff = true; }), false);
      assert.equal(asynchronousHandoff, false, 'a Promise callback cannot escape the protected handoff');
      selected.push({ localChoices, input });
    }
    const sessions = [];
    try {
      for (const party of [recipient, sender]) {
        const selectedChoice = selected[party === recipient ? 0 : 1];
        const lease = await acquireTemporaryRoomRoute({ identity: party.identity, devices: party.devices,
          rosters: party.rosters, membership, storage: party.storage,
          profileId: party.local.profileId, deviceId: party.local.deviceId,
          serverId, expected: rooms.get(party), expectedRosterHead: party.expected.rosterHead,
          signal, requireCurrent: current, openTLS: roomTLS, clock });
        assert.ok(lease, 'both exact Friends devices must hold their independent room admission');
        const mailbox = await openRelayMailbox({ origin: lease.route.origin, expected: {
          profileId: party.local.profileId, deviceId: party.local.deviceId,
          relayId, generationId, fingerprint: tlsFingerprint, rosterHead: lease.rosterHead, scopes: 4 | 8,
        }, signal: lease.signal, openTLS: lease.openTLS, signChallenge: lease.signChallenge });
        assert.equal(mailbox.supportsRouteCandidateConsent, true,
          'temporary room must advertise the existing bilateral candidate protocol');
        sessions.push({ party, lease, mailbox, guard: { signal: lease.signal,
          withSend: start => selectedChoice.localChoices.withCurrentHandoff(selectedChoice.input,
            () => {
              if (!current() || !lease.requireCurrent()) throw new Error('Temporary candidate authority changed');
              start();
            }) } });
      }
      const [first, second] = sessions;
      const proposals = await exchangePostAcceptRendezvous({ api, sender, recipient, carrierRoute, carrierTLS,
        candidateRoom: rooms.get(sender), senderChoice: selected[1], signal, current });
      assert.equal(proposals.sender.rendezvous.id, proposals.recipient.rendezvous.id);
      async function stockCandidate(party, peer, selectedChoice) {
        const rows = await party.storage.transaction(tx => listFriendsDirectRoutesFromTransaction(tx, {
          localProfileId: party.local.profileId, nowMs: clock() }));
        const prior = rows.find(row => row.active && row.direct?.context?.peerProfileId === peer.local.profileId &&
          row.direct.context.peerDeviceId === peer.local.deviceId && row.route.relayId === carrierRoute.relayId);
        assert.ok(prior, 'each stock candidate needs its own current accepted A carrier');
        const consent = createFriendsNativeConsentProvider({ credentials: party.credentials,
          friendsIdentity: party.identity, now: clock, openTLS: carrierTLS, trackRevocations: true });
        const { createNativeFriendsDirectMessaging } = require('../electron/friends-native-direct-messaging.cjs');
        const direct = createNativeFriendsDirectMessaging({ api, devices: party.devices, consent,
          textTTL: 15_000, enableTemporaryPostAcceptCarrier: true, clock });
        assert.equal(await direct.acceptedConsent.onActiveSnapshot({ snapshot: {
          ...prior.active, context: prior.direct.context, binding: prior.direct.binding, digest: prior.digest },
        storage: party.storage, leaseSignal: signal, requireCurrent: current }), true);
        const issuer = createNativeTemporaryRendezvousSender({ api, identity: party.identity,
          devices: party.devices, acquireCarrier: direct.acquireTemporaryPostAcceptCarrier,
          choice: selectedChoice.localChoices, clock });
        return createNativeTemporaryPostAcceptCandidate({ identity: party.identity, devices: party.devices,
          rosters: party.rosters, membership, api, choice: selectedChoice.localChoices, issuer,
          acquireCarrier: direct.acquireTemporaryPostAcceptCarrier, openTLS: roomTLS, clock });
      }
      const senderCandidate = await stockCandidate(sender, recipient, selected[1]);
      const recipientCandidate = await stockCandidate(recipient, sender, selected[0]);
      const candidateInput = (party, selectedChoice) => ({ ...selectedChoice.input,
        carrierRoute, signal, requireCurrent: current });
      assert.deepEqual(await senderCandidate.advance(candidateInput(sender, selected[1])), { status: 'waiting' });
      assert.deepEqual(await recipientCandidate.advance(candidateInput(recipient, selected[0])), { status: 'waiting' });
      const join = (actor, peer) => actor.mailbox.joinRouteCandidateConsent({
        rendezvousId: actor.party === sender ? proposals.sender.rendezvous.id : proposals.recipient.rendezvous.id,
        expiresAtMs: actor.party === sender ? proposals.sender.rendezvous.expiresAtMs : proposals.recipient.rendezvous.expiresAtMs,
        peerProfileId: peer.party.local.profileId, peerDeviceId: peer.party.local.deviceId }, actor.guard);
      const ready = await join(second, first);
      assert.equal(ready?.status, 'ready');
      assert.match(ready.digest, /^[a-f0-9]{64}$/);
      assert.equal((await join(first, second)).digest, ready.digest, 'retry must resolve the exact same candidate offer');
      assert.equal((await first.mailbox.lookupDirectConsent({ digest: ready.digest }, first.guard)).active, false,
        'one confirmation must not authorize delivery');
      assert.deepEqual(await senderCandidate.advance(candidateInput(sender, selected[1])), { status: 'active' });
      assert.deepEqual(await recipientCandidate.advance(candidateInput(recipient, selected[0])), { status: 'active' });
      const discoveredInbox = createTemporaryFriendsDirectInbox({ api, devices: recipient.devices,
        acquireRoute: input => recipientCandidate.acquireRoute(input), postAcceptCandidate: recipientCandidate,
        clock, tick: clock });
      let discoveredRoutes = [];
      const stopDiscovery = discoveredInbox.subscribeRoutes({ profileId: recipient.local.profileId,
        deviceId: recipient.local.deviceId, storage: recipient.storage, signal, requireCurrent: current,
        replaceRoutes: routes => { discoveredRoutes = routes; } });
      try {
        for (let attempt = 0; attempt < 30 && !discoveredRoutes.length; attempt++)
          await new Promise(resolve => setTimeout(resolve, 10));
        assert.ok(discoveredRoutes.some(route => route.relayId === relayId && route.generationId === generationId),
          'stock temporary inbox discovers the active B candidate from protected state');
        const discovered = discoveredRoutes.find(route => route.relayId === relayId && route.generationId === generationId);
        const liveMailbox = await discovered.open(signal);
        assert.ok(liveMailbox, 'stock temporary inbox can open the discovered B route');
        discovered.close(liveMailbox);
      } finally { stopDiscovery(); }
      for (const actor of sessions) {
        const active = await actor.mailbox.lookupDirectConsent({ digest: ready.digest }, actor.guard);
        assert.equal(active.active, true, 'the exact two votes must authorize both directed routes');
        assert.ok(active.sendRevision > 0 && active.receiveRevision > 0 && active.expiresAtMs > clock());
      }
      const recovered = await senderCandidate.acquireRoute({ ...candidateInput(sender, selected[1]),
        temporaryRoom: rooms.get(sender) });
      assert.equal(recovered?.routeBinding.digest, ready.digest,
        'stock candidate must recheck the active B route after its protected commit');
      assert.equal(recovered.requireCurrent(), true,
        'the A carrier and B room leases must remain live after acquireRoute returns');
      assert.equal(await sender.storage.transaction(tx => recovered.verifyPair(tx)), true,
        'the returned route must retain its exact protected A pair and B candidate');
      assert.equal(recovered.peerDeviceCount, 2,
        'the recipient roster contains the sibling that does not yet have a B candidate');
      assert.deepEqual(await senderCandidate.withTextRecipients({ ...candidateInput(sender, selected[1]),
        temporaryRoom: rooms.get(sender), expectedPairRevision: recovered.context.pairRevision,
        friendSinceMs: recovered.context.friendSinceMs }, () => assert.fail('partial cohort sent an ordinary DM')),
      { status: 'temporary-devices-unavailable' }, 'a partial candidate cannot authorize ordinary DM fanout');
      const stockTemporary = createNativeTemporaryDirectRoute({ identity: sender.identity,
        devices: sender.devices, rosters: sender.rosters, membership, api, openTLS: roomTLS,
        clock, postAcceptCandidate: senderCandidate });
      const selectedRoute = await stockTemporary.acquireRoute({ ...candidateInput(sender, selected[1]),
        peerDeviceId: recipient.local.deviceId, temporaryRoom: rooms.get(sender) });
      assert.equal(selectedRoute?.routeBinding.digest, ready.digest,
        'stock temporary route lookup must select the exact active candidate');
      assert.deepEqual(await stockTemporary.withTextRecipients({ ...candidateInput(sender, selected[1]),
        temporaryRoom: rooms.get(sender), expectedPairRevision: recovered.context.pairRevision,
        friendSinceMs: recovered.context.friendSinceMs }, () => assert.fail('stock partial cohort sent ordinary DM')),
      { status: 'temporary-devices-unavailable' });
      recovered?.release();
      assert.equal(recovered.requireCurrent(), false, 'release must close the retained authority');
      if (process.env.PAWTALK_QUALIFY_POST_ACCEPT_SIBLING === '1') {
        postAcceptCandidate = { digest: ready.digest, expiresAtMs: ready.routeExpiresAtMs,
          senderChoice: selected[1], recipientChoice: selected[0], proposal: proposals.sender,
          senderCandidate, recipientCandidate };
      } else {
        const held = await senderCandidate.acquireRoute({ ...candidateInput(sender, selected[1]),
          temporaryRoom: rooms.get(sender) });
        assert.ok(held, 'the candidate is live before explicit revocation');
        await first.mailbox.invalidateDirectConsent({ digest: ready.digest,
          requestId: randomBytes(32).toString('hex') }, first.guard);
        for (const actor of sessions) {
          assert.equal((await actor.mailbox.lookupDirectConsent({ digest: ready.digest }, actor.guard)).active, false,
            'the exact route must close for both devices after an explicit revoke');
        }
        assert.equal(await senderCandidate.acquireRoute({ ...candidateInput(sender, selected[1]),
          temporaryRoom: rooms.get(sender) }), null,
        'the stock route must refuse a revoked Relay permission even with its protected candidate row');
        for (const { localChoices, input } of selected) {
          assert.equal((await localChoices.revoke({ ...input, expectedRevision: 1 }))?.revoked, true);
          assert.equal(await localChoices.readCurrent(input), null,
            'local explicit revocation must also close the protected selection');
          let handedOff = false;
          assert.equal(await localChoices.withCurrentHandoff(input, () => { handedOff = true; }), false);
          assert.equal(handedOff, false, 'a revoked choice must never start another network handoff');
        }
        assert.equal(await sender.storage.transaction(tx => held.verifyPair(tx)), false,
          'an already acquired candidate cannot stage after its protected B choice is revoked');
        assert.equal(await sender.storage.transaction(tx => selectedRoute.verifyPair(tx)), false,
          'stock temporary delivery cannot reuse a route after the protected choice changes');
        selectedRoute.release();
        held.release();
        assert.equal(await recipientCandidate.acquireRoute({ ...candidateInput(recipient, selected[0]),
          temporaryRoom: rooms.get(recipient) }), null,
        'a revoked local choice cannot revive the protected candidate on the other exact device');
      }
    } finally {
      for (const { mailbox, lease } of sessions.reverse()) { mailbox.close(); lease.release(); }
    }
  }
  // The accepted first-contact resolution belongs to the original Relay. A
  // newly selected room must not infer a friend route from its own-device
  // grant, or accept an old request ID as authority for the foreign pair.
  {
    const lease = await acquireTemporaryRoomRoute({ identity: recipient.identity, devices: recipient.devices,
      rosters: recipient.rosters, membership, storage: recipient.storage,
      profileId: recipient.local.profileId, deviceId: recipient.local.deviceId,
      serverId, expected: rooms.get(recipient), expectedRosterHead: recipient.expected.rosterHead,
      signal, requireCurrent: current, openTLS: roomTLS, clock });
    assert.ok(lease, 'the current recipient must retain its exact room admission');
    let mailbox;
    try {
      mailbox = await openRelayMailbox({ origin: lease.route.origin, expected: {
        profileId: recipient.local.profileId, deviceId: recipient.local.deviceId,
        relayId, generationId, fingerprint: tlsFingerprint, rosterHead: lease.rosterHead, scopes: 4 | 8,
      }, signal: lease.signal, openTLS: lease.openTLS, signChallenge: lease.signChallenge });
      assert.equal(mailbox.supportsDirectConsentIssue, true, 'the room must expose the current direct-consent issuer');
      let denied;
      try {
        denied = await mailbox.issueDirectConsent({ requesterId: sender.local.profileId,
          requestId, includeRouteExpiry: true }, { signal: lease.signal,
          withSend: start => lease.withAuthority(requireAuthority => {
            if (current() && requireAuthority()) start();
          }) });
      } catch (error) { denied = error; }
      assert.equal(denied?.code, 'DM_RELAY_MAILBOX_DENIED',
        `a separate room cannot manufacture a direct route from another Relay (${denied?.code ?? typeof denied})`);
    } finally { mailbox?.close(); lease.release(); }
  }
  const scopeFor = party => ({ storage: party.storage, profileId: party.local.profileId,
    deviceId: party.local.deviceId, peerDeviceId: other(party).local.deviceId,
    temporaryRoom: rooms.get(party), signal, requireCurrent: current });
  for (const party of [recipient, sibling]) {
    const choiceScope = scopeFor(party);
    const checkedRoom = await acquireTemporaryRoomRoute({ identity: party.identity, devices: party.devices,
      rosters: party.rosters, membership, storage: party.storage, profileId: party.local.profileId,
      deviceId: party.local.deviceId, serverId, expected: rooms.get(party),
      expectedRosterHead: party.expected.rosterHead, ownDevicePeerId: other(party).local.deviceId,
      signal, requireCurrent: current, openTLS: roomTLS, clock });
    assert.ok(checkedRoom, 'the room must bind the exact current sibling device');
    checkedRoom.release();
    const controlInput = { ...choiceScope, serverId, expected: rooms.get(party), expectedRosterHead: party.expected.rosterHead };
    const control = createNativeTemporaryOwnDeviceConsentControl({ identity: party.identity, devices: party.devices,
      rosters: party.rosters, membership, storage: party.storage, openTLS: roomTLS, clock });
    const offer = await control.prepareOffer(controlInput);
    assert.ok(offer, 'the exact pair must receive a current room consent offer');
    const choice = await readTemporaryOwnDeviceChoice(choiceScope);
    let waiting;
    const result = await control.confirmPrepared(controlInput, offer, async approval => {
      waiting = await beginTemporaryOwnDeviceChoice(choiceScope, { expectedRevision: choice.revision,
        digest: approval.digest, approval });
      return Boolean(waiting);
    }, 'friendship');
    assert.ok(waiting && result, 'each device must save its own choice and cast a signed vote');
    const settled = await settleTemporaryOwnDeviceChoice(choiceScope, { expectedRevision: waiting.revision, result });
    assert.ok(settled);
  }
  for (const party of parties) {
    const selected = await readTemporaryOwnDeviceChoice(scopeFor(party));
    const approval = await acquireTemporaryOwnDeviceApproval(scopeFor(party), {
      expectedRevision: selected.revision, allowWaiting: true, clock });
    assert.ok(approval);
    try {
      const lease = await acquireNativeTemporaryOwnDeviceRelay({ identity: party.identity, devices: party.devices,
        rosters: party.rosters, membership, storage: party.storage, profileId: party.local.profileId,
        deviceId: party.local.deviceId, peerDeviceId: other(party).local.deviceId,
        serverId, expected: rooms.get(party), expectedRosterHead: party.expected.rosterHead,
        openTLS: roomTLS, clock, signal, requireCurrent: () => current() && approval.requireCurrent() });
      assert.ok(lease);
      try {
        const localSignalProof = await party.devices.issueSignalIdentityProof({ profileId: party.local.profileId,
          deviceId: party.local.deviceId, rosterProof: room.roster, rosters: party.rosters,
          storage: party.storage, api, clock, signal });
        assert.ok(localSignalProof);
        // The first lookup may be denied until its peer publishes. Its own
        // publication is still a real, choice-gated operation on this room.
        try { await lease.acquireCapability('sender', { approval, api, localSignalProof, signal }); }
        catch (error) { if (error?.code !== 'DM_RELAY_MAILBOX_DENIED') throw error; }
      } finally { lease.release(); }
    } finally { approval.release(); }
  }
  for (const party of parties) {
    const selected = await readTemporaryOwnDeviceChoice(scopeFor(party));
    if (selected?.status === 'waiting') {
      const approval = await acquireTemporaryOwnDeviceApproval(scopeFor(party), {
        expectedRevision: selected.revision, allowWaiting: true, clock });
      assert.ok(approval);
      try {
        const lease = await acquireNativeTemporaryOwnDeviceRelay({ identity: party.identity, devices: party.devices,
          rosters: party.rosters, membership, storage: party.storage, profileId: party.local.profileId,
          deviceId: party.local.deviceId, peerDeviceId: other(party).local.deviceId,
          serverId, expected: rooms.get(party), expectedRosterHead: party.expected.rosterHead,
          openTLS: roomTLS, clock, signal, requireCurrent: () => current() && approval.requireCurrent() });
        assert.ok(lease, 'a pending local vote must reacquire the current room authority');
        try {
          const localSignalProof = await party.devices.issueSignalIdentityProof({ profileId: party.local.profileId,
            deviceId: party.local.deviceId, rosterProof: room.roster, rosters: party.rosters,
            storage: party.storage, api, clock, signal });
          assert.ok(localSignalProof);
          const sending = await lease.acquireCapability('sender', { approval, api, localSignalProof, signal })
            .catch(error => { throw new Error(`waiting ${party === recipient ? 'recipient' : 'sibling'} sender capability: ${error.message}`); });
          const receiving = await lease.acquireCapability('recipient', { approval, api, signal })
            .catch(error => { throw new Error(`waiting ${party === recipient ? 'recipient' : 'sibling'} recipient capability: ${error.message}`); });
          if (!sending || !receiving) {
            const rawSend = await lease.queryPermission('sender', { localSignalProof, signal });
            const rawReceive = await lease.queryPermission('recipient', { signal });
            throw new Error(`waiting choice did not acquire both directions: sender=${Boolean(sending)}, recipient=${Boolean(receiving)}, ` +
              `revisions=${approval.permissionRevisions.join('/')}, observed=${rawSend?.routeRevision}/${rawReceive?.routeRevision}, ` +
              `deadline=${approval.permissionExpiresAtMs}/${rawSend?.expiresAtMs}/${rawReceive?.expiresAtMs}`);
          }
          assert.equal((await settleTemporaryOwnDeviceChoice(scopeFor(party), { expectedRevision: selected.revision,
            result: { status: 'active', digest: selected.digest, approval: selected.approval } }))?.status, 'active');
        } finally { lease.release(); }
      } finally { approval.release(); }
    }
  }
  for (const party of parties) {
    const selected = await readTemporaryOwnDeviceChoice(scopeFor(party));
    assert.equal(selected?.status, 'active', 'both exact devices must hold the active friendship-category choice');
    assert.equal(selected.approval.category, 'friendship');
  }
  assert.equal(await new FriendsPairStore({ storage: sibling.storage,
    localProfileId: sibling.local.profileId }).readPair(sibling.local.profileId, sender.local.profileId), null,
  'the room approval alone must not create a friendship on the sibling');
  return { rooms, membership, current, scopeFor, postAcceptCandidate };
}

async function installCandidateSiblingFriendship({ room, roomTLS, api, recipient, sibling, sender,
  signal, approved, receiverCapability }) {
  assert.ok(approved.postAcceptCandidate, 'the two exact contacts must confirm the new room before sibling authorization');
  const issuer = createNativeTemporarySiblingConsent({ identity: sender.identity, devices: sender.devices,
    rosters: sender.rosters, membership: approved.membership, api, openTLS: roomTLS, clock,
    temporaryDirect: approved.postAcceptCandidate.senderCandidate });
  const collector = createNativeTemporarySiblingConsent({ identity: sibling.identity, devices: sibling.devices,
    rosters: sibling.rosters, membership: approved.membership, api, openTLS: roomTLS, clock });
  const invite = { storage: sender.storage, localProfileId: sender.local.profileId,
    peerProfileId: recipient.local.profileId, peerRoot: recipient.root.profileKey,
    anchorPeerDeviceId: recipient.local.deviceId, siblingDeviceId: sibling.local.deviceId,
    temporaryRoom: approved.rooms.get(sender), signal, requireCurrent: approved.current };
  const receive = { storage: sibling.storage, capability: receiverCapability,
    localRoot: sibling.root.profileKey, peerRoot: sender.root.profileKey,
    peerDeviceId: sender.local.deviceId, temporaryRoom: approved.rooms.get(sibling),
    signal, requireCurrent: approved.current,
    withOwnSelection: work => sibling.temporaryOwn.approval.withCurrent(work) };
  assert.equal((await issuer.request(invite))?.status, 'pending');
  assert.deepEqual(await collector.collect(receive, trusted =>
    trusted.episodeId === approved.postAcceptCandidate.proposal.episodeId), { status: 'waiting' });
  const from = await issuer.request(invite);
  const to = await collector.collect(receive, trusted =>
    trusted.episodeId === approved.postAcceptCandidate.proposal.episodeId);
  for (const [party, candidate, ownDevice] of [[sender, from, undefined], [sibling, to, receiverCapability]]) {
    assert.equal(candidate?.status, 'active', 'both exact contacts need live bilateral sibling consent');
    try {
      const proof = readNativeTemporarySiblingConsent(candidate);
      assert.equal(proof?.episodeId, approved.postAcceptCandidate.proposal.episodeId);
      assert.deepEqual(await installVerifiedTemporarySiblingRelationship({ storage: party.storage, candidate,
        ownDevice, localRoot: party.root.profileKey, signal, requireCurrent: approved.current, clock,
        lifecycleOrigin: { identity: party.identity, devices: party.devices, rosters: party.rosters } }),
      { status: 'installed' });
    } finally { candidate.release(); }
  }
  const pair = await new FriendsPairStore({ storage: sibling.storage,
    localProfileId: sibling.local.profileId }).readPair(sibling.local.profileId, sender.local.profileId);
  assert.equal(acceptedFriendsEpisode(pair?.pair, sibling.local.profileId, sender.local.profileId),
    approved.postAcceptCandidate.proposal.episodeId,
  'the new device must install the exact accepted episode with the two original lifecycle authors');
  const siblingOriginScope = { profileId: sender.local.profileId, peerId: sibling.local.profileId,
    episodeId: approved.postAcceptCandidate.proposal.episodeId };
  const siblingOrigin = await sibling.storage.transaction(tx => readLifecycleOriginFromTransaction(tx, siblingOriginScope));
  assert.equal(siblingOrigin?.origin?.authorDeviceId, sibling.local.deviceId,
    'verified sibling installs only its own signed lifecycle origin');
  assert.equal(await sibling.storage.transaction(tx => readLifecycleOriginFromTransaction(tx,
    { profileId: sibling.local.profileId, peerId: sender.local.profileId,
      episodeId: siblingOriginScope.episodeId })), null,
  'the peer origin still requires original authenticated peer delivery');
  const senderPair = await new FriendsPairStore({ storage: sender.storage,
    localProfileId: sender.local.profileId }).readPair(sender.local.profileId, recipient.local.profileId);
  const stockTemporary = createNativeTemporaryDirectRoute({ identity: sender.identity, devices: sender.devices,
    rosters: sender.rosters, membership: approved.membership, api, openTLS: roomTLS,
    clock, postAcceptCandidate: approved.postAcceptCandidate.senderCandidate });
  assert.equal(await stockTemporary.withTextRecipients({ storage: sender.storage,
    profileId: sender.local.profileId, peerId: recipient.local.profileId,
    expectedPairRevision: senderPair.pair.revision, friendSinceMs: senderPair.pair.friendSinceMs,
    temporaryRoom: approved.rooms.get(sender), signal, requireCurrent: approved.current },
  async cohort => {
    assert.deepEqual(cohort.peerDeviceIds, [recipient.local.deviceId, sibling.local.deviceId].sort());
    assert.equal(cohort.targets.length, 2, 'candidate and sibling permissions must cover the whole signed roster');
    assert.equal(await sender.storage.transaction(tx => cohort.verifyTargets(tx)), true);
    return 'ready';
  }), 'ready', 'the original candidate and separately confirmed sibling route form one full cohort');
  await qualifyPostAcceptOrdinaryDelivery({ api, room, roomTLS, sender, recipient, sibling,
    approved, stockTemporary, senderPair, signal });
  const choice = approved.postAcceptCandidate.senderChoice;
  const lease = await acquireTemporaryRoomRoute({ identity: sender.identity, devices: sender.devices,
    rosters: sender.rosters, membership: approved.membership, storage: sender.storage,
    profileId: sender.local.profileId, deviceId: sender.local.deviceId, serverId: room.serverId,
    expected: approved.rooms.get(sender), expectedRosterHead: sender.expected.rosterHead,
    signal, requireCurrent: approved.current, openTLS: roomTLS, clock });
  assert.ok(lease);
  let mailbox;
  try {
    mailbox = await openRelayMailbox({ origin: lease.route.origin, expected: {
      profileId: sender.local.profileId, deviceId: sender.local.deviceId,
      relayId: room.relayId, generationId: room.generationId, fingerprint: room.tlsFingerprint,
      rosterHead: lease.rosterHead, scopes: 4 | 8,
    }, signal: lease.signal, openTLS: lease.openTLS, signChallenge: lease.signChallenge });
    const guard = { signal: lease.signal,
      withSend: start => choice.localChoices.withCurrentHandoff(choice.input, start) };
    await mailbox.invalidateDirectConsent({ digest: approved.postAcceptCandidate.digest,
      requestId: randomBytes(32).toString('hex') }, guard);
    assert.equal((await mailbox.lookupDirectConsent({ digest: approved.postAcceptCandidate.digest }, guard)).active, false);
    assert.deepEqual(await stockTemporary.withTextRecipients({ storage: sender.storage,
      profileId: sender.local.profileId, peerId: recipient.local.profileId,
      expectedPairRevision: senderPair.pair.revision, friendSinceMs: senderPair.pair.friendSinceMs,
      temporaryRoom: approved.rooms.get(sender), signal, requireCurrent: approved.current },
    () => assert.fail('revoked candidate reopened the full cohort')),
    { status: 'temporary-devices-unavailable' }, 'the sibling route cannot substitute for a revoked original candidate');
  } finally { mailbox?.close(); lease.release(); }
  assert.equal(await issuer.request(invite), null,
    'a revoked candidate anchor must not produce another sibling authorization');
  assert.equal((await new FriendsPairStore({ storage: sibling.storage,
    localProfileId: sibling.local.profileId }).readPair(sibling.local.profileId, sender.local.profileId))?.peerRoot,
  sender.root.profileKey, 'revoking transport must not erase the locally verified friendship');
  return pair;
}

async function qualifyPostAcceptOrdinaryDelivery({ api, room, roomTLS, sender, recipient, sibling,
  approved, stockTemporary, senderPair, signal }) {
  const live = approved.current;
  assert.equal(await publishTemporarySiblingSignalPreKey({ api, identity: sibling.identity,
    devices: sibling.devices, rosters: sibling.rosters, membership: approved.membership,
    storage: sibling.storage, temporaryRoom: approved.rooms.get(sibling),
    profileId: sibling.local.profileId, deviceId: sibling.local.deviceId,
    rosterHead: sibling.expected.rosterHead, signal, requireCurrent: live,
    lifetimeMs: 30_000, slots: 1, openTLS: roomTLS, clock }), true);
  const text = createNativeFriendsDirectOutbox({ api, devices: sender.devices,
    acquireRoute: stockTemporary.acquireRoute, withTextRecipients: stockTemporary.withTextRecipients,
    requireCompleteTextRoster: true, temporaryRoute: true, textTTL: 25_000,
    prepareTemporarySiblingBootstrap: createNativeTemporarySiblingSignalBootstrap({ api,
      acquireRoute: stockTemporary.acquireRoute, clock }), clock });
  const messageId = randomBytes(32).toString('hex');
  const scope = { store: sender.storage, profileId: sender.local.profileId,
    peerId: recipient.local.profileId, expectedPairRevision: senderPair.pair.revision,
    friendSinceMs: senderPair.pair.friendSinceMs, temporaryRoom: approved.rooms.get(sender),
    signal, requireCurrent: live, messageId, text: 'Native post-accept B full roster' };
  assert.deepEqual(await text.stage(scope), { status: 'staged' });
  const page = await listStagedOutgoingDMText({ storage: sender.storage,
    senderProfileId: sender.local.profileId, senderDeviceId: sender.local.deviceId, nowMs: clock() });
  const targets = page.items.filter(item => item.address.recipientProfileId === recipient.local.profileId);
  assert.deepEqual(targets.map(item => item.address.recipientDeviceId).sort(),
    [recipient.local.deviceId, sibling.local.deviceId].sort());
  const published = await processRelayOutboxPage({ storage: sender.storage,
    local: { profileId: sender.local.profileId, deviceId: sender.local.deviceId }, signal,
    mayProceed: live, now: clock,
    resolveRoute: (address, operationSignal) => text.outbox.resolveRoute(address, operationSignal,
      { storage: sender.storage, requireCurrent: live }) });
  assert.equal(published.accepted, 2, 'both exact B ciphertext copies must reach the Relay');
  for (const party of [recipient, sibling, sender]) {
    const provider = party === sender ? stockTemporary : createNativeTemporaryDirectRoute({
      identity: party.identity, devices: party.devices, rosters: party.rosters,
      membership: approved.membership, api, openTLS: roomTLS, clock,
      ...(party === recipient && { postAcceptCandidate: approved.postAcceptCandidate.recipientCandidate }),
    });
    const local = { profileId: party.local.profileId, deviceId: party.local.deviceId };
    const reverse = party === sender ? recipient : sender;
    const probe = await provider.acquireRoute({ storage: party.storage, profileId: local.profileId,
      peerId: reverse.local.profileId, peerDeviceId: reverse.local.deviceId,
      temporaryRoom: approved.rooms.get(party), signal, requireCurrent: live });
    assert.ok(probe, `the ${party === sender ? 'sender' : party === sibling ? 'sibling' : 'recipient'} B peer route must be live`);
    probe.release();
    const inbox = await openRelayMailbox({ origin: room.origin, expected: { ...local,
      relayId: room.relayId, generationId: room.generationId, fingerprint: room.tlsFingerprint,
      rosterHead: party.expected.rosterHead, scopes: 4 | 8 }, signal, openTLS: roomTLS,
    signChallenge: challenge => party.devices.signRelayChallenge({ ...challenge, clock }) });
    const resolver = createNativeFriendsDirectInbox({ api, devices: party.devices, temporary: true,
      acquireRoute: provider.acquireRoute, subscribeRoutes: () => () => {}, clock });
    try {
      const result = await processRelayInboxPage({ inbox, local, signal, mayProceed: live,
        resolvePeer: (address, operationSignal, _fetchIdentity, route, envelopeId) =>
          resolver.resolvePeer({ address, envelopeId, route, temporaryRoom: approved.rooms.get(party),
            store: party.storage, signal: operationSignal, requireCurrent: live }) });
      assert.equal(result.failed, 0, 'B inbox cannot reject a freshly authorized native packet');
      assert.equal(result.processed, party === sender ? 2 : 1,
        `B device must process its exact text or receipt copies: ${JSON.stringify(result)}`);
    } finally { inbox.close(); }
  }
  for (const { address } of targets) {
    const saved = await sender.storage.transaction(tx => tx.getOutgoing(address));
    assert.match(saved?.receiptDigest ?? '', /^[a-f0-9]{64}$/,
      'each device must provide its own cryptographic delivery receipt');
  }
}

async function transferOriginalFriendshipToSibling({ room, roomTLS, api, recipient, sibling, sender, signal, approved }) {
  const { rooms, membership, current, scopeFor } = approved;
  const parties = [recipient, sibling];
  const other = party => party === recipient ? sibling : recipient;
  const resources = [];
  try {
    for (const party of parties) {
      const selected = await readTemporaryOwnDeviceChoice(scopeFor(party));
      const approval = await acquireTemporaryOwnDeviceApproval(scopeFor(party), {
        expectedRevision: selected.revision, clock });
      assert.ok(approval);
      resources.push(() => approval.release());
      const lease = await acquireNativeTemporaryOwnDeviceRelay({ identity: party.identity, devices: party.devices,
        rosters: party.rosters, membership, storage: party.storage, profileId: party.local.profileId,
        deviceId: party.local.deviceId, peerDeviceId: other(party).local.deviceId,
        serverId: room.serverId, expected: rooms.get(party), expectedRosterHead: party.expected.rosterHead,
        openTLS: roomTLS, clock, signal, requireCurrent: () => current() && approval.requireCurrent() });
      assert.ok(lease);
      resources.push(() => lease.release());
      const acquireCapability = async (role, { signal: operation }) => {
        const localSignalProof = role === 'sender' ? await party.devices.issueSignalIdentityProof({
          profileId: party.local.profileId, deviceId: party.local.deviceId, rosterProof: room.roster,
          rosters: party.rosters, storage: party.storage, api, clock, signal: operation }) : undefined;
        return lease.acquireCapability(role, { approval, api, localSignalProof, signal: operation });
      };
      const worker = await createNativeFriendsOwnDeviceBootstrapWorker({ identity: party.identity, devices: party.devices,
        rosters: party.rosters, api, storage: party.storage, signal, clock, packetTTL: 25_000, preKeyTTL: 30_000,
        selection: { profileId: party.local.profileId, deviceId: party.local.deviceId,
          peerDeviceId: other(party).local.deviceId, requireCurrent: () => current() && approval.requireCurrent(),
          withCurrent: approval.withCurrent, temporary: { relayId: room.relayId, generationId: room.generationId,
            acquireCapability, temporaryRoom: rooms.get(party), relationshipProgress: {} } } });
      assert.ok(worker);
      resources.push(() => worker.close());
      party.temporaryOwn = { approval, lease, acquireCapability, worker };
    }
    const deadline = clock() + 38_000;
    let states;
    do {
      states = await Promise.all(parties.map(party => party.temporaryOwn.worker.poll()));
      if (states.every(state => state.status === 'ready')) break;
      await delay(50, undefined, { signal });
    } while (current() && clock() < deadline);
    assert.deepEqual(states.map(state => state.status), ['ready', 'ready'],
      'both approved own devices must establish the room-bound Signal session');
    const senderCapability = await recipient.temporaryOwn.acquireCapability('sender', { signal });
    const receiverCapability = await sibling.temporaryOwn.acquireCapability('recipient', { signal });
    assert.ok(senderCapability && receiverCapability);
    const outgoing = await openOwnDeviceRelayMailbox({ capability: senderCapability, signal });
    const incoming = await openOwnDeviceRelayMailbox({ capability: receiverCapability, signal });
    resources.push(() => outgoing.close(), () => incoming.close());
    const source = createDMOwnDeviceSync({ api, storage: recipient.storage, capability: senderCapability, clock,
      relationship: { peerId: sender.local.profileId, localRoot: recipient.root.profileKey,
        peerRoot: sender.root.profileKey, requireCurrent: current } });
    const target = createDMOwnDeviceSync({ api, storage: sibling.storage, capability: receiverCapability, clock,
      relationship: { localRoot: sibling.root.profileKey, requireCurrent: current } });
    const expiresAtMs = Math.min(clock() + 20_000, senderCapability.context.expiresAtMs - 1);
    const planned = await source.planRelationship({ expiresAtMs });
    assert.equal(planned.status, 'stage', 'the source must capture its original signed accepted episode');
    assert.equal((await source.stageRelationship(planned)).status, 'staged');
    assert.equal((await source.sendPending({ transport: outgoing, signal })).status, 'relay-accepted');
    const listing = await incoming.pending();
    assert.equal(listing.items.length, 1);
    assert.deepEqual(await target.receive({ reference: listing.items[0], transport: incoming, signal }),
      { status: 'staged', acknowledged: true });
    const staged = await withCurrentStagedFriendsRelationship({ storage: sibling.storage, capability: receiverCapability,
      localRoot: sibling.root.profileKey, peerRoot: sender.root.profileKey, signal, requireCurrent: current, clock },
    (_tx, proof) => proof);
    assert.equal(staged?.evidence.episodeId, planned.expectedEpisodeId);
    assert.ok(staged.evidence.requests[0].request.signature && staged.evidence.requests[0].acceptance.signature);
    assert.equal(await new FriendsPairStore({ storage: sibling.storage,
      localProfileId: sibling.local.profileId }).readPair(sibling.local.profileId, sender.local.profileId), null,
    'verified staging must not activate friendship without an independently confirmed sibling route');
    if (approved.postAcceptCandidate) {
      await installCandidateSiblingFriendship({ room, roomTLS, api, recipient, sibling, sender,
        signal, approved, receiverCapability });
    }
    // End the old category's application sessions before revoking its
    // authority, while the exact TLS-bound release remains deliverable.
    await Promise.all(parties.map(party => party.temporaryOwn.worker.close()));
    const siblingScope = scopeFor(sibling);
    const selected = await readTemporaryOwnDeviceChoice(siblingScope);
    const closed = await closeTemporaryOwnDeviceChoice(siblingScope, {
      expectedRevision: selected.revision, digest: selected.digest });
    assert.equal(closed?.status, 'closed');
    const control = createNativeTemporaryOwnDeviceConsentControl({ identity: sibling.identity, devices: sibling.devices,
      rosters: sibling.rosters, membership, storage: sibling.storage, openTLS: roomTLS, clock });
    const requestId = createHash('sha256').update('pawtalk-temporary-own-device-revoke-v1\0')
      .update(selected.digest).digest('hex');
    assert.equal((await control.revoke({ ...siblingScope, serverId: room.serverId, expected: rooms.get(sibling),
      expectedRosterHead: sibling.expected.rosterHead, digest: selected.digest, requestId }, () => current()))?.status,
    'revoked');
    assert.equal((await acknowledgeTemporaryOwnDeviceRevocation(siblingScope, {
      expectedRevision: closed.revision, digest: selected.digest }))?.revocationPending, false);
    assert.equal(await withCurrentStagedFriendsRelationship({ storage: sibling.storage, capability: receiverCapability,
      localRoot: sibling.root.profileKey, peerRoot: sender.root.profileKey, signal, requireCurrent: current, clock },
    () => assert.fail('revoked sibling choice exposed an old staged proof')), null);
    return staged;
  } finally {
    for (const close of resources.reverse()) await close();
    for (const party of parties) delete party.temporaryOwn;
  }
}

async function qualifySiblingInteractiveCategory({ room, roomTLS, api, recipient, sibling,
  signal, approved, category }) {
  assert.ok(['poll', 'checklist'].includes(category));
  const { rooms, membership, current, scopeFor } = approved;
  const parties = [recipient, sibling];
  const other = party => party === recipient ? sibling : recipient;
  const control = party => createNativeTemporaryOwnDeviceConsentControl({ identity: party.identity,
    devices: party.devices, rosters: party.rosters, membership, storage: party.storage,
    openTLS: roomTLS, clock });
  for (const party of parties) {
    const scope = scopeFor(party);
    const selected = await readTemporaryOwnDeviceChoice(scope);
    if (!selected || selected.status === 'closed') continue;
    const closed = await closeTemporaryOwnDeviceChoice(scope,
      { expectedRevision: selected.revision, digest: selected.digest });
    assert.equal(closed?.status, 'closed');
    const requestId = createHash('sha256').update('pawtalk-temporary-own-device-revoke-v1\0')
      .update(selected.digest).digest('hex');
    const revoked = await control(party).revoke({ ...scope, serverId: room.serverId,
      expected: rooms.get(party), expectedRosterHead: party.expected.rosterHead,
      digest: selected.digest, requestId }, () => current());
    assert.equal(revoked?.status, 'revoked');
    assert.equal((await acknowledgeTemporaryOwnDeviceRevocation(scope,
      { expectedRevision: closed.revision, digest: selected.digest }))?.revocationPending, false);
  }
  for (const party of parties) {
    const scope = scopeFor(party);
    const input = { ...scope, serverId: room.serverId, expected: rooms.get(party),
      expectedRosterHead: party.expected.rosterHead };
    const provider = control(party);
    const offer = await provider.prepareOffer(input);
    assert.ok(offer, `new ${category} offer needs both current room grants`);
    const prior = await readTemporaryOwnDeviceChoice(scope);
    let waiting;
    const result = await provider.confirmPrepared(input, offer, async approval => {
      waiting = await beginTemporaryOwnDeviceChoice(scope,
        { expectedRevision: prior.revision, digest: approval.digest, approval });
      return Boolean(waiting);
    }, category);
    assert.ok(waiting && result, `the exact ${category} consent needs a signed local vote`);
    assert.ok(await settleTemporaryOwnDeviceChoice(scope,
      { expectedRevision: waiting.revision, result }));
  }
  const selections = new Map();
  for (const party of parties) {
    const scope = scopeFor(party);
    let selected = await readTemporaryOwnDeviceChoice(scope);
    if (selected.status === 'waiting') {
      const approval = await acquireTemporaryOwnDeviceApproval(scope,
        { expectedRevision: selected.revision, allowWaiting: true, clock });
      assert.ok(approval);
      try {
        const lease = await acquireNativeTemporaryOwnDeviceRelay({ identity: party.identity,
          devices: party.devices, rosters: party.rosters, membership, storage: party.storage,
          profileId: party.local.profileId, deviceId: party.local.deviceId,
          peerDeviceId: other(party).local.deviceId, serverId: room.serverId,
          expected: rooms.get(party), expectedRosterHead: party.expected.rosterHead,
          openTLS: roomTLS, clock, signal, requireCurrent: () => current() && approval.requireCurrent() });
        assert.ok(lease);
        try {
          const localSignalProof = await party.devices.issueSignalIdentityProof({
            profileId: party.local.profileId, deviceId: party.local.deviceId,
            rosterProof: room.roster, rosters: party.rosters, storage: party.storage,
            api, clock, signal });
          assert.ok(await lease.acquireCapability('sender', { approval, api, localSignalProof, signal }));
          assert.ok(await lease.acquireCapability('recipient', { approval, api, signal }));
          assert.equal((await settleTemporaryOwnDeviceChoice(scope, {
            expectedRevision: selected.revision,
            result: { status: 'active', digest: selected.digest, approval: selected.approval },
          }))?.status, 'active');
        } finally { lease.release(); }
      } finally { approval.release(); }
      selected = await readTemporaryOwnDeviceChoice(scope);
    }
    assert.equal(selected?.status, 'active');
    assert.equal(selected.approval.category, category);
    selections.set(party, selected);
  }
  assert.equal(selections.get(recipient).digest, selections.get(sibling).digest,
    'both exact devices must share one opaque room consent while binding the category locally');
  return selections;
}

async function queueSiblingInteractiveOriginal({ room, roomTLS, approved, recipient, sibling, sender,
  category, originals, signal }) {
  let active = recipient;
  const handlers = new Map();
  const delegate = field => new Proxy({}, { get: (_target, method) => (...args) => active[field][method](...args) });
  registerTemporaryFriendsOwnDeviceSyncIPC({ ipcMain: { handle: (name, handler) => handlers.set(name, handler) },
    authorized: () => {}, captureDocument: () => () => {}, captureForeground: () => () => {},
    withSelectionAccess: work => work({ ...approved.scopeFor(active), localDeviceId: active.local.deviceId }),
    identity: { get: () => active.identity.get() }, devices: delegate('devices'), rosters: delegate('rosters'),
    membership: approved.membership, clock,
    acquireRoom: options => acquireTemporaryRoomRoute({ ...options, openTLS: roomTLS }),
    createControl: options => createNativeTemporaryOwnDeviceConsentControl({ ...options, openTLS: roomTLS }),
    listOriginals: (tx, input) => originals.listLocalAuthoredSourcesFromTransaction(tx, input),
    confirmTransfer: prepared => prepared.category === category && prepared.peerId === sender.local.profileId &&
      prepared.peerDeviceId === (active === recipient ? sibling : recipient).local.deviceId,
  });
  const queue = handlers.get('friends-temporary-own-device-interactive-transfer');
  assert.equal(typeof queue, 'function');
  const choose = async (party, other, role) => {
    active = party;
    return queue({}, room.serverId, other.local.deviceId, sender.local.profileId, role, category);
  };
  const outbound = await choose(recipient, sibling, 'sender');
  const inbound = await choose(sibling, recipient, 'recipient');
  assert.equal(outbound?.status, 'queued', `B1 ${category} original must become a protected sync job`);
  assert.equal(inbound?.status, 'queued', `B2 ${category} import must have a separate protected job`);
  const authored = await recipient.storage.transaction(tx => listOwnInteractiveAuthorJobsFromTransaction(tx,
    { profileId: recipient.local.profileId, deviceId: recipient.local.deviceId, nowMs: clock() }));
  assert.ok(authored.some(job => job.approval.category === category && job.peerId === sender.local.profileId &&
    job.body.event.type === (category === 'poll' ? 'poll.vote' : 'checklist.mark')),
  `B1 ${category} job must retain the original checked event, not a sibling retelling`);
  signal.throwIfAborted();
  return { outbound, inbound };
}

async function deliverSiblingInteractiveOriginal({ room, roomTLS, api, approved, recipient, sibling, sender,
  route, openTLS, signal, category, selections, originals }) {
  const parties = [recipient, sibling];
  const current = approved.current;
  const direct = new Map();
  const controls = new Map();
  const resources = [];
  const freshnessTrace = [];
  const lastPoll = new Map();
  const lastInbox = new Map();
  const lastRefresh = new Map();
  const trace = (stage, turn) => {
    if (process.env.PAWTALK_DM03_TRANSFER_TRACE) writeFileSync(process.env.PAWTALK_DM03_TRANSFER_TRACE,
      JSON.stringify({ category, stage, turn, at: clock() }));
  };
  const { createNativeFriendsDirectMessaging } = require('../electron/friends-native-direct-messaging.cjs');
  const peerRouteTLS = (origin, fingerprint, options) => openTLS(origin, fingerprint, options);
  try {
    for (const party of [sender, ...parties]) {
      const control = createLifecycleControlPolicy({ deviceIdentity: party.devices, rosters: party.rosters,
        readIdentity: () => party.identity.get(), clock });
      controls.set(party, control);
      direct.set(party, createNativeFriendsDirectMessaging({ api, devices: party.devices,
        consent: createFriendsNativeConsentProvider({ credentials: party.credentials,
          friendsIdentity: party.identity, now: clock, openTLS: peerRouteTLS, trackRevocations: true }),
        lifecycleControl: control, clock, textTTL: 30_000 }));
    }
    const workers = new Map();
    for (const party of parties) {
      const other = party === recipient ? sibling : recipient;
      const selected = selections.get(party);
      assert.equal(selected?.approval?.category, category);
      const approval = await acquireTemporaryOwnDeviceApproval(approved.scopeFor(party),
        { expectedRevision: selected.revision, clock });
      assert.ok(approval);
      resources.push(() => approval.release());
      const lease = await acquireNativeTemporaryOwnDeviceRelay({ identity: party.identity,
        devices: party.devices, rosters: party.rosters, membership: approved.membership,
        storage: party.storage, profileId: party.local.profileId, deviceId: party.local.deviceId,
        peerDeviceId: other.local.deviceId, serverId: room.serverId, expected: approved.rooms.get(party),
        expectedRosterHead: party.expected.rosterHead, openTLS: roomTLS, clock, signal,
        requireCurrent: () => current() && approval.requireCurrent() });
      assert.ok(lease);
      resources.push(() => lease.release());
      const acquireCapability = async (role, { signal: operation }) => {
        const localSignalProof = role === 'sender' ? await party.devices.issueSignalIdentityProof({
          profileId: party.local.profileId, deviceId: party.local.deviceId, rosterProof: room.roster,
          rosters: party.rosters, storage: party.storage, api, clock, signal: operation }) : undefined;
        return lease.acquireCapability(role, { approval, api, localSignalProof, signal: operation });
      };
      const interactiveAuthor = { limits: interactiveLimits.journal, requestSignal: signal,
        requestCurrent: () => current() && approval.requireCurrent(),
        authorizeEpisode: (tx, scope) => controls.get(party).forStorage(party.storage).authorizeEpisode(tx, scope),
        async requestFreshness(input) {
          const result = await direct.get(party).lifecycleFreshness.request(input);
          freshnessTrace.push([party === recipient ? 'B1' : 'B2', input.role, result?.status]);
          if (freshnessTrace.length > 30) freshnessTrace.shift();
          return result;
        },
        readOriginal: (tx, input) => party === recipient
          ? originals.readLocalAuthoredSource(tx, { peerId: input.peerId, objectId: input.objectId,
            eventId: input.eventId }) : null };
      const worker = await createNativeFriendsOwnDeviceBootstrapWorker({ identity: party.identity,
        devices: party.devices, rosters: party.rosters, api, storage: party.storage, signal, clock,
        packetTTL: 25_000, preKeyTTL: 30_000, interactiveAuthor,
        selection: { profileId: party.local.profileId, deviceId: party.local.deviceId,
          peerDeviceId: other.local.deviceId, requireCurrent: () => current() && approval.requireCurrent(),
          withCurrent: approval.withCurrent, temporary: { relayId: room.relayId,
            generationId: room.generationId, acquireCapability, temporaryRoom: approved.rooms.get(party),
            relationshipProgress: {}, transferChoice: { ...selected.approval, digest: selected.digest } } } });
      assert.ok(worker);
      workers.set(party, worker);
      resources.push(() => worker.close());
    }
    const deadline = clock() + 40_000;
    let turns = 0;
    while (current() && clock() < deadline && turns++ < 80) {
      for (const party of parties) {
        trace(`poll-${party === recipient ? 'B1' : 'B2'}-begin`, turns);
        lastPoll.set(party, await workers.get(party).poll());
        trace(`poll-${party === recipient ? 'B1' : 'B2'}-end`, turns);
      }
      for (const party of [sender, ...parties]) {
        trace(`refresh-${party === sender ? 'A' : party === recipient ? 'B1' : 'B2'}-begin`, turns);
        lastRefresh.set(party, await direct.get(party).acceptedConsent.refreshActiveRoutes({ storage: party.storage,
          profileId: party.local.profileId, leaseSignal: signal, signal, requireCurrent: current }));
        trace(`refresh-${party === sender ? 'A' : party === recipient ? 'B1' : 'B2'}-end`, turns);
        const inbox = await openRelayMailbox({ origin: route.origin, expected: party.expected, signal,
          openTLS, signChallenge: challenge => party.devices.signRelayChallenge({ ...challenge, clock }) });
        try {
          const result = await processRelayInboxPage({ inbox, local: party.local, signal, mayProceed: current, now: clock,
            resolvePeer: (address, operationSignal, fetchSignalIdentity, selected, envelopeId) =>
              direct.get(party).inbox.resolvePeer({ address, envelopeId, route: { ...route, ...selected },
                store: party.storage, storageIdentity: party.storage,
                signal: operationSignal, requireCurrent: current, fetchSignalIdentity }) });
          lastInbox.set(party, result);
        } finally { if (typeof inbox.release === 'function') await inbox.release(); else inbox.close(); }
      }
      const jobs = await recipient.storage.transaction(tx => listOwnInteractiveAuthorJobsFromTransaction(tx,
        { profileId: recipient.local.profileId, deviceId: recipient.local.deviceId, nowMs: clock() }));
      if (!jobs.some(job => job.approval.category === category)) return;
      if (turns === 8 && !(await recipient.storage.transaction(tx =>
        readLifecycleAuthorsFromTransaction(tx, { profileId: recipient.local.profileId,
          peerId: sender.local.profileId, episodeId: jobs[0]?.episodeId })))) break;
      await delay(50, undefined, { signal });
    }
    const jobs = await Promise.all(parties.map(party => party.storage.transaction(tx =>
      listCurrentOwnTransferJobsFromTransaction(tx, { storage: party.storage,
        approval: { profileId: party.local.profileId, deviceId: party.local.deviceId,
          peerDeviceId: (party === recipient ? sibling : recipient).local.deviceId,
          category, consentDigest: selections.get(party).digest,
          rosterHead: party.expected.rosterHead, relayId: room.relayId,
          generationId: room.generationId, expiresAtMs: selections.get(party).approval.permissionExpiresAtMs },
        nowMs: clock() }))));
    const episodeId = jobs[0]?.[0]?.episodeId;
    const authors = await Promise.all(parties.map(party => party.storage.transaction(tx =>
      readLifecycleAuthorsFromTransaction(tx, { profileId: party.local.profileId,
        peerId: sender.local.profileId, episodeId }))));
    const challenge = await Promise.all(parties.map(party => party.storage.transaction(async tx => {
      const key = [party.local.profileId, party.local.deviceId,
        sender.local.profileId, sender.local.deviceId].join('.');
      const raw = await tx.getState('friends-lifecycle-challenge-v1', key);
      if (!raw) return null;
      try { const row = JSON.parse(raw.toString('utf8')); return { accepted: row.accepted,
        active: row.expiresAtMs > clock() }; } finally { raw.fill(0); }
    })));
    const routes = await Promise.all([sender, ...parties].map(party => listFriendsDirectRoutes({
      storage: party.storage, localProfileId: party.local.profileId, nowMs: clock() })));
    const originOutbox = await Promise.all(parties.map(party => sender.storage.transaction(async tx => {
      const key = [sender.local.profileId, sender.local.deviceId,
        party.local.profileId, party.local.deviceId].join('.');
      const raw = await tx.getState('friends-lifecycle-origin-send-v1', key);
      if (!raw) return null;
      try { const row = JSON.parse(raw.toString('utf8')); return { accepted: row.accepted,
        active: row.expiresAtMs > clock() }; } finally { raw.fill(0); }
    })));
    assert.fail(`${category} original transfer did not complete: ${JSON.stringify({ turns,
      jobs: jobs.map(rows => rows.map(row => [row.role, row.peerId, row.episodeId])),
      authors: authors.map(value => value?.authors?.map(author => author.deviceId)), challenge, originOutbox,
      routes: routes.map(rows => rows.map(row => [row.peerDeviceId, row.active?.sendRevision,
        row.active?.receiveRevision, row.active?.expiresAtMs - clock(), row.direct?.authority?.grantRevision])),
      poll: parties.map(party => lastPoll.get(party)),
      refresh: [sender, ...parties].map(party => ({ active: lastRefresh.get(party)?.activeSnapshots?.length,
        retry: lastRefresh.get(party)?.retry })),
      inbox: [sender, ...parties].map(party => lastInbox.get(party)), freshnessTrace })}`);
  } finally { for (const release of resources.reverse()) await release(); }
}


async function runDirectly() {
  assert.equal(process.platform, 'win32');
  assert.equal(process.arch, 'x64');
  assert.equal(process.versions.electron, '45.2.1');
  assert.equal(safeStorage.isEncryptionAvailable(), true);
  const signalPackage = path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE);
  assert.equal(JSON.parse(readFileSync(path.join(signalPackage, 'package.json'), 'utf8')).version, '0.108.7');
  const api = require(signalPackage);
  const native = require(path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE));
  const afterAccepted = process.env.PAWTALK_QUALIFY_FIRST_CONTACT_COMPOSITION === '1'
    ? async ({ fixture, api, sender, recipient, sibling, route, signal, openTLS, requestId, exchange }) => {
      for (const [party, peer] of [[sender, recipient], [recipient, sender]]) {
        const pair = await new FriendsPairStore({ storage: party.storage,
          localProfileId: party.local.profileId }).readPair(party.local.profileId, peer.local.profileId);
        assert.equal(pair?.pair?.requests?.find(row => row.requestId === requestId)?.status, 'accepted');
        const episodeId = acceptedFriendsEpisode(pair.pair, party.local.profileId, peer.local.profileId);
        assert.match(episodeId, /^[a-f0-9]{64}$/);
        const evidence = await party.storage.transaction(tx => readFriendsRelationshipEvidenceFromTransaction(tx, {
          localProfileId: party.local.profileId, peerProfileId: peer.local.profileId,
          pair: pair.pair, nowMs: clock(),
        }));
        assert.equal(evidence?.episodeId, episodeId, 'the current party retains original signed friendship evidence');
        assert.equal(evidence.requests.length, 1);
        assert.ok(evidence.requests[0].request?.signature && evidence.requests[0].acceptance?.signature,
          'neither signed lifecycle author may be replaced by a sibling assertion');
      }
      if (sibling) {
        const room = fixture.temporaryOwnRoom;
        assert.ok(room && room.profileId === recipient.local.profileId);
        const roomTLS = fixtureTLS({ origin: room.dialOrigin, certPem: room.certPem }, room.origin,
          room.tlsFingerprint, { pinOnly: true });
        const noteStage = async stage => {
          if (process.env.PAWTALK_QUALIFY_INTERACTIVE_SIBLING !== '1') return;
          writeFileSync(path.join(room.telemetryDirectory, stage), 'ready');
          await probeTemporaryRoomEnrollment({ origin: room.origin,
            tlsFingerprint: room.tlsFingerprint, signal, requireCurrent, openTLS: roomTLS });
        };
        const branded = await probeTemporaryRoomEnrollment({ origin: room.origin,
          tlsFingerprint: room.tlsFingerprint, signal, requireCurrent, openTLS: roomTLS });
        assert.deepEqual({ ...branded }, { origin: room.origin, tlsFingerprint: room.tlsFingerprint,
          relayId: room.relayId, generationId: room.generationId },
        'the separately enrolled temporary room must be observed through pinned HTTPS');
        const pair = await new FriendsPairStore({ storage: sibling.storage,
          localProfileId: sibling.local.profileId }).readPair(sibling.local.profileId, sender.local.profileId);
        assert.equal(pair, null, 'a newly enrolled sibling has no imported friendship before E2EE transfer');
        const workers = [];
        try {
          for (const [party, other] of [[recipient, sibling], [sibling, recipient]]) {
            const worker = await createNativeFriendsOwnDeviceBootstrapWorker({
              identity: party.identity, devices: party.devices, rosters: party.rosters, api,
              storage: party.storage, selection: { profileId: party.local.profileId,
                deviceId: party.local.deviceId, peerDeviceId: other.local.deviceId, route,
                requireCurrent, withCurrent: action => action() }, packetTTL: 20_000,
              preKeyTTL: 30_000, signal, clock, openTLS,
            });
            assert.ok(worker, 'approved exact-device bootstrap worker must be available');
            workers.push(worker);
          }
          const deadline = clock() + 30_000;
          let states;
          do {
            states = await Promise.all(workers.map(worker => worker.poll()));
            if (states.every(state => state.status === 'ready')) break;
            await delay(50, undefined, { signal });
          } while (clock() < deadline);
          assert.deepEqual(states.map(state => state.status), ['ready', 'ready'],
            'both current roster devices must establish the same authorized Signal session');
          await noteStage('bootstrap');
        } finally { await Promise.all(workers.map(worker => worker.close())); }
        assert.equal(await new FriendsPairStore({ storage: sibling.storage,
          localProfileId: sibling.local.profileId }).readPair(sibling.local.profileId, sender.local.profileId), null,
        'Signal bootstrap without a selected friendship category must not import or synthesize the pair');
        const approved = await qualifyTemporaryOwnFriendship({ room, branded, roomTLS, carrierRoute: route,
          carrierTLS: openTLS, api, recipient, sibling, sender,
          requestId, signal });
        await transferOriginalFriendshipToSibling({ room, roomTLS, api, recipient, sibling, sender, signal, approved });
        await noteStage('friendship');
        if (process.env.PAWTALK_QUALIFY_INTERACTIVE_SIBLING === '1') {
          assert.equal(fixture.historyInteractive, true);
          assert.notEqual(recipient.storage, sibling.storage, 'the two devices need independent protected stores');
          const pair = await new FriendsPairStore({ storage: sibling.storage,
            localProfileId: sibling.local.profileId }).readPair(sibling.local.profileId, sender.local.profileId);
          const original = await new FriendsPairStore({ storage: recipient.storage,
            localProfileId: recipient.local.profileId }).readPair(recipient.local.profileId, sender.local.profileId);
          assert.equal(acceptedFriendsEpisode(pair?.pair, sibling.local.profileId, sender.local.profileId),
            acceptedFriendsEpisode(original?.pair, recipient.local.profileId, sender.local.profileId),
          'the sibling must verify the exact original signed friendship episode');
          const timeline = await recipient.storage.transaction(tx => tx.readConversationTimeline({
            profileId: recipient.local.profileId, peerId: sender.local.profileId, nowMs: clock() }));
          const ids = new Map(timeline.items.filter(item => [pollTitle, checklistTitle].includes(item.text))
            .map(item => [item.text, item.messageId]));
          assert.equal(ids.size, 2, 'the peer must have delivered both original interactive objects');
          for (const [title, messageId] of ids) {
            assert.equal(await sibling.storage.transaction(tx => tx.readConversationInteractiveItem({
              profileId: sibling.local.profileId, peerId: sender.local.profileId,
              messageId, direction: 'incoming', nowMs: clock() })), null,
            `${title}: verified friendship alone must not import an original interactive event`);
          }
          const { activatePersistentSiblingConsent, deliverOriginalInteractiveRootsToSibling } =
            require('./dm-friends-fanout-relay-native.cjs');
          const persistent = await activatePersistentSiblingConsent({ api, fixture, sender, sibling,
            route, signal, openTLS, clock });
          assert.equal(persistent.get(sender)?.digest, fixture.peerSiblingConsent.digest);
          assert.equal(persistent.get(sibling)?.digest, fixture.peerSiblingConsent.digest);
          const deliveredRoots = await deliverOriginalInteractiveRootsToSibling({ api, sender, sibling,
            route, consent: persistent, signal, openTLS, clock, interactiveLimits });
          assert.deepEqual(deliveredRoots.map(source => source.scope.rootMessageId).sort(),
            [...ids.values()].sort(), 'B2 must receive exactly A\'s original poll and checklist');
          await sibling.storage.close();
          sibling.storage = sibling.open('open');
          for (const [title, messageId] of ids) {
            const restored = await sibling.storage.transaction(tx => tx.readConversationInteractiveItem({
              profileId: sibling.local.profileId, peerId: sender.local.profileId,
              messageId, direction: 'incoming', nowMs: clock() }));
            assert.equal(restored?.text, title,
              'B2 must retain the independently admitted original after SQLCipher reopen');
          }
          const selection = await readTemporaryOwnDeviceChoice(approved.scopeFor(sibling));
          assert.notEqual(selection?.approval?.category, 'poll');
          assert.notEqual(selection?.approval?.category, 'checklist');
          const pollChoice = await qualifySiblingInteractiveCategory({ room, roomTLS, api,
            recipient, sibling, signal, approved, category: 'poll' });
          const originals = createDMInteractiveOutbox({ storage: recipient.storage.delivery(() => ({
            encryptMessage: async () => Buffer.from([1]) })), profileId: recipient.local.profileId,
          deviceId: recipient.local.deviceId, now: clock, requireCurrent, limits: interactiveLimits,
          authorizePeer: () => null, resolveObject: () => null });
          const authoredPoll = await recipient.storage.transaction(tx =>
            originals.listLocalAuthoredSourcesFromTransaction(tx, { peerId: sender.local.profileId, category: 'poll' }));
          assert.ok(authoredPoll.sources.some(({ source }) => source.body.event.type === 'poll.vote'),
            'the recipient original vote must remain an indexed protected source after peer delivery');
          await queueSiblingInteractiveOriginal({ room, roomTLS, approved, recipient, sibling,
            sender, category: 'poll', originals, signal });
          await deliverSiblingInteractiveOriginal({ room, roomTLS, api, approved, recipient, sibling,
            sender, route, openTLS, signal, category: 'poll', selections: pollChoice, originals });
          const pollOnSibling = await readSiblingInteractiveProjection(sibling,
            sender.local.profileId, ids.get(pollTitle));
          assert.equal(pollOnSibling?.tally?.votingProfiles, 1,
            'B2 must project the exact B1-authored vote over A original poll: ' + JSON.stringify(pollOnSibling));
          await noteStage('poll');
          const checklistChoice = await qualifySiblingInteractiveCategory({ room, roomTLS, api,
            recipient, sibling, signal, approved, category: 'checklist' });
          await queueSiblingInteractiveOriginal({ room, roomTLS, approved, recipient, sibling,
            sender, category: 'checklist', originals, signal });
          await deliverSiblingInteractiveOriginal({ room, roomTLS, api, approved, recipient, sibling,
            sender, route, openTLS, signal, category: 'checklist', selections: checklistChoice, originals });
          const checklistOnSibling = await readSiblingInteractiveProjection(sibling,
            sender.local.profileId, ids.get(checklistTitle));
          assert.equal(checklistOnSibling?.items?.[0]?.mark, 'checked',
            'B2 must project the exact B1-authored mark over A original checklist');
          await noteStage('checklist');
          await sibling.storage.close();
          sibling.storage = sibling.open('open');
          const reopenedPoll = await readSiblingInteractiveProjection(sibling,
            sender.local.profileId, ids.get(pollTitle));
          const reopenedChecklist = await readSiblingInteractiveProjection(sibling,
            sender.local.profileId, ids.get(checklistTitle));
          assert.equal(reopenedPoll?.tally?.votingProfiles, 1,
            'B2 poll projection must survive SQLCipher restart');
          assert.equal(reopenedChecklist?.items?.[0]?.mark, 'checked',
            'B2 checklist projection must survive SQLCipher restart');
          for (const party of [recipient, sibling]) {
            assert.notEqual(pollChoice.get(party).digest, checklistChoice.get(party).digest,
              'checklist must require a distinct signed consent after poll');
            const currentChoice = await readTemporaryOwnDeviceChoice(approved.scopeFor(party));
            assert.equal(currentChoice.approval.category, 'checklist');
          }
          exchange.interactiveSiblingPreconditions = true;
        }
      }
    } : undefined;
  const result = await exercise(JSON.parse(readFileSync(0, 'utf8')), api, native, { afterAccepted });
  if (qualifyPaw) process.stdout.write('PAW_TWO_SIDED_RESULT ');
  process.stdout.write(`${JSON.stringify(result)}\n`, () => app.exit(0));
}
const launchedDirectly = require.main === module ||
  (process.argv[1] && path.resolve(process.argv[1]) === __filename);
if (launchedDirectly) app.whenReady().then(runDirectly).catch(error => {
  process.stderr.write(`${error.stack}\n`, () => app.exit(1));
});

module.exports = launchedDirectly ? { exercise } : { exercise, firstContactParty };
