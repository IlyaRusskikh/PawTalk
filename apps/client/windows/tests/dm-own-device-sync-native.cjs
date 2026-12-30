'use strict';

const assert = require('node:assert/strict');
const { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign } = require('node:crypto');
const { mkdtempSync, mkdirSync, readFileSync } = require('node:fs');
const { mkdir, open, readFile, rm, writeFile } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { app, safeStorage, BrowserWindow, ipcMain } = require('electron');
const { friendsRosterRecordFrame, friendsRosterWriterFrame } = require('../../../../shared/friends-device-roster.mjs');
const { applyFriendshipEvent } = require('../../../../shared/dm-friendship.mjs');
const { CredentialStore } = require('../electron/credentials.cjs');
const { openOwnDeviceRelayMailbox } = require('../electron/dm-own-device-relay-mailbox.cjs');
const { createDMOwnDeviceSync } = require('../electron/dm-own-device-sync.cjs');
const { captureFriendsHistoryTextReview } = require('../electron/friends-history-transfer.cjs');
const { listOwnInteractiveAuthorJobsFromTransaction, queueCurrentOwnInteractiveAuthorEventFromTransaction,
  readOwnInteractiveBackfillFromTransaction, readCompletedOriginalFromTransaction } =
  require('../electron/friends-own-interactive-author-jobs.cjs');
const { createDMInteractiveOutbox } = require('../electron/dm-interactive-outgoing.cjs');
const { dispatchFriendsOwnTransfer, readOwnInteractiveCompletionFromTransaction } =
  require('../electron/friends-own-transfer-dispatch.cjs');
const { createLifecycleFreshness, captureLifecycleAuthorsFromTransaction,
  lifecycleContextDigest, originFrame, proofFrame } = require('../electron/friends-lifecycle-freshness.cjs');
const { enqueueOwnTransferJobFromTransaction, listCurrentOwnTransferJobsFromTransaction,
  readAcceptedOwnTransferOfferFromTransaction } =
  require('../electron/friends-own-transfer-jobs.cjs');
const { listStagedOutgoingDMText } = require('../electron/dm-outgoing-text.cjs');
const { listPendingFriendsTextFromTransaction } = require('../electron/friends-pending-text.cjs');
const { createFriendsOwnPresencePolicy } = require('../electron/presence/friends-own-presence-policy.cjs');
const { encodeOwnPresencePolicyEnvelope } = require('../electron/presence/dm-own-presence-policy-envelope.cjs');
const { createFriendsOwnPresenceProvider } = require('../electron/presence/friends-own-presence-provider.cjs');
const { presencePublisherFrame } = require('../electron/presence/friends-presence-publisher.cjs');
const { dispatchFriendsOwnPresence } = require('../electron/presence/friends-own-presence-dispatch.cjs');
const { createDMOwnDeviceBootstrap, ownDeviceSignalState } = require('../electron/dm-own-device-bootstrap.cjs');
const { createNativeFriendsOwnDeviceBootstrapWorker } = require('../electron/friends-native-own-device-bootstrap.cjs');
const { registerFriendsOwnDeviceRelayIPC } = require('../electron/friends-own-device-relay-ipc.cjs');
const { readOwnDeviceRelayChoice, retainOwnDeviceRelayChoice } = require('../electron/friends-own-device-relay-choice.cjs');
const { createFriendsOwnDeviceRelayRuntime } = require('../electron/friends-own-device-relay-runtime.cjs');
const { registerTemporaryFriendsOwnDeviceSyncIPC } = require('../electron/friends-temporary-own-device-ipc.cjs');
const { createNativeTemporaryOwnDeviceConsentControl } = require('../electron/friends-native-temporary-own-device-consent.cjs');
const { acquireNativeTemporaryOwnDeviceRelay } = require('../electron/friends-native-temporary-own-device-relay.cjs');
const { acquireTemporaryRoomRoute } = require('../electron/friends-local-relay-route.cjs');
const { createLocalRelayEnrollmentAdmissions } = require('../electron/friends-local-relay-admissions.cjs');
const { probeTemporaryRoomEnrollment } = require('../electron/friends-relay-capabilities.cjs');
const { readTemporaryOwnDeviceSelection, acquireTemporaryOwnDeviceApproval } = require('../electron/friends-temporary-own-device-choice.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { createDMSignalBinding, provisionDMSignalPreKeys } = require('../electron/dm-signal-binding.cjs');
const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
const { createFriendsOwnDeviceSyncAuthority, readOwnDeviceSyncAuthority, issueTemporaryOwnDeviceSyncCapability } =
  require('../electron/friends-own-device-sync-authority.cjs');
const { FriendsRelayAdmissions } = require('../electron/friends-relay-admissions.cjs');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
const { registerTemporaryFriendsRelationshipIPC } = require('../electron/friends-temporary-relationship-ipc.cjs');
const { preparePrivateFriendRequest, preparePrivateFriendResolution, verifyPrivateFriendRequest } = require('../electron/friends-request-proof.cjs');
const { saveFriendsRelationshipRequestFromTransaction, saveFriendsRelationshipAcceptanceFromTransaction,
  readStagedFriendsRelationshipEvidenceFromTransaction, listCurrentStagedFriendsRelationships, withCurrentStagedFriendsRelationship,
  clearFriendsRelationshipProofFromTransaction } =
  require('../electron/friends-relationship-proof.cjs');
const { acceptedFriendsEpisode } = require('../electron/friends-accepted-episode.cjs');
const { recordLocalFriendsClosureFromTransaction, readFriendsClosureImportGuardFromTransaction } =
  require('../electron/friends-relationship-closure.cjs');
const { newSharedPinChange } = require('../electron/dm-shared-pin.cjs');
const { readSharedPinWinner, settleSharedPin, stageOwnSharedPin } = require('../electron/dm-shared-pin-state.cjs');
const { createAdmittedOwnDeviceSyncPermissionReader } = require('../electron/friends-native-own-device-permission.cjs');
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { friendsProfileIdForRoot } = require('../electron/friends-root-public.cjs');
const { signFriendsSignalIdentityProof } = require('../electron/friends-signal-identity.cjs');
const { signFriendsSignalPreKeyProof } = require('../electron/friends-signal-prekey.cjs');
const { ensureFriendsSignalIdentity, readFriendsSignalIdentity } = require('../electron/friends-signal-local-setup.cjs');
const { fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');
const { encodeDMFileEnvelope, dmFileManifestDigest, dmFileCaptionDigest } = require('../electron/dm-file-envelope.cjs');
const { encodeDMFilePreviewEnvelope, decodeDMFilePreviewEnvelope } = require('../electron/dm-file-preview-envelope.cjs');
const { stageDMIncomingFileGroup, verifyDMIncomingFileGroup } = require('../electron/dm-incoming-file-group.cjs');
const { projectFriendsGalleryDescriptor, captureArchivedFriendsAttachment } = require('../electron/friends-history-attachment-transfer.cjs');
const { createOwnPreviewTransfer } = require('../electron/friends-own-preview-transfer.cjs');
const { projectFileManifest } = require('../electron/dm-history-attachment.cjs');
const { sealFriendsFile } = require('../electron/friends-file-crypto.cjs');
const { friendsFileAAD, buildFriendsFileManifest } = require('../electron/friends-file-manifest.cjs');
const { persistReceivedFriendsFile, saveReceivedFriendsFile } = require('../electron/friends-received-file-store.cjs');
const { exerciseNativeSharedUnpin } = require('./dm-own-shared-unpin-native.cjs');

const directory = mkdtempSync(path.join(tmpdir(), 'pawtalk-own-device-sync-'));
const userData = path.join(directory, 'electron');
mkdirSync(userData);
app.setPath('userData', userData);
app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');
app.on('window-all-closed', () => {}); // The temporary IPC fixture window is not the lifetime owner.
const id = () => randomBytes(32).toString('hex');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
let openedPermissions = 0;
let openedMailboxes = 0;
const signFrame = (key, bytes) => sign(null, bytes, key).toString('base64url');
const address = (sender, recipient) => ({ senderProfileId: sender.profileId, senderDeviceId: sender.deviceId,
  recipientProfileId: recipient.profileId, recipientDeviceId: recipient.deviceId, envelopeId: id() });

function identity(seed) {
  let privateKey;
  if (seed === undefined) ({ privateKey } = generateKeyPairSync('ed25519'));
  else {
    assert.match(seed, /^[a-f0-9]{64}$/);
    const key = Buffer.from('302e020100300506032b657004220420' + seed, 'hex');
    try { privateKey = createPrivateKey({ key, format: 'der', type: 'pkcs8' }); }
    finally { key.fill(0); }
  }
  const publicKey = createPublicKey(privateKey);
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  return { privateKey, deviceKey, deviceId: sha(Buffer.from(deviceKey, 'base64url')) };
}

function roster(root, writer, devices, expiresAtMs) {
  const approval = { writerDevice: writer.deviceId, writerKey: writer.deviceKey, afterRevision: 0,
    afterDigest: null, formerAuthority: null, validUntilMs: expiresAtMs };
  const frame = friendsRosterWriterFrame(root.deviceKey, approval);
  approval.signature = signFrame(root.privateKey, frame);
  const authorityId = createHash('sha256').update(frame).update(Buffer.from(approval.signature, 'base64url')).digest('hex');
  const record = { revision: 1, predecessor: null, expiresAtMs,
    devices: devices.map(({ deviceId, deviceKey }) => ({ deviceId, deviceKey })).sort((a, b) => a.deviceId < b.deviceId ? -1 : 1) };
  record.signature = signFrame(writer.privateKey, friendsRosterRecordFrame(root.deviceKey, authorityId, record));
  return { version: 2, root: root.deviceKey, approval, record };
}

async function initializeParty({ name, native, api, device, profile, proof, clock }) {
  const home = path.join(directory, name);
  mkdirSync(home);
  const credentials = new CredentialStore(path.join(home, 'credentials'), {
    isEncryptionAvailable: () => safeStorage.isAsyncEncryptionAvailable(),
    async encryptString(value) { return safeStorage.encryptStringAsync(value); },
    async decryptString(value) { return (await safeStorage.decryptStringAsync(value)).result; },
  });
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: { get: () => profile } });
  const deviceDER = device.privateKey.export({ format: 'der', type: 'pkcs8' });
  try {
    // Install only fixture keys in this disposable DPAPI-protected profile.
    await credentials.save('pawtalk:friends:device:v1:' + profile.profileId,
      JSON.stringify({ version: 1, profileId: profile.profileId, privateKey: deviceDER.toString('base64url') }));
  } finally { deviceDER.fill(0); }
  const observed = await rosters.observe({ localProfileId: profile.profileId, pinnedRoot: profile.profileKey, proof, nowMs: clock() });
  assert.equal(observed.decision, 'accepted');
  const rosterHead = observed.head.digest;
  const db = path.join(home, 'own-device.db');
  const key = randomBytes(32);
  const open = mode => new DMTransactionalState(native.open(db, key, mode), profile.profileId);
  const storage = open('initialize');
  const local = { profileId: profile.profileId, deviceId: device.deviceId };
  try {
    const signal = await ensureFriendsSignalIdentity({ api, storage, ...local, allowCreate: true, requireCurrent: () => true });
    assert.equal(signal.status, 'ready');
    local.registrationId = signal.registrationId;
    return { local, storage, rosterHead, rosters, devices, open, key, db, credentials, proof: signFriendsSignalIdentityProof({
      ...local, rosterHead, signalPublicKey: signal.signalPublicKey, devicePrivateKey: device.privateKey,
    }) };
  } catch (error) {
    try { await storage.close(); } finally { key.fill(0); }
    throw error;
  }
}

async function httpsMailbox(input, context, connect) {
  const endpoint = new URL(input.dialOrigin);
  assert.equal(endpoint.protocol, 'https:');
  assert.equal(endpoint.hostname, '127.0.0.1');
  assert(endpoint.port);
  const sessions = new Map();
  const submits = [];
  const settled = new Set();
  let reads = 0;
  let loseSubmit = false;
  let loseAck = false;
  const openTLS = fixtureTLS({ origin: input.dialOrigin, certPem: input.certPem }, context.route.origin,
    context.route.tlsFingerprint, { pinOnly: true });

  async function session(role) {
    const current = sessions.get(role);
    if (current?.requireCurrent()) return current;
    current?.close();
    openedMailboxes++;
    let next;
    try {
      next = await connect(role, openTLS);
    } catch (error) {
      throw new Error(`Fixture ${role} mailbox handshake failed after ${openedPermissions} permission and ${openedMailboxes} mailbox opens (${error?.code ?? error?.name})`,
        { cause: error });
    }
    sessions.set(role, next);
    return next;
  }

  // The fixture reconnects before entering the engine fence. An in-fence
  // connection handshake would try to acquire the same protected authority.
  async function transport(role) {
    const scoped = await session(role);
    if (role === 'sender') return Object.freeze({ ...scoped, async submit(packet, guard) {
      submits.push(Buffer.from(packet.ciphertext));
      const result = await scoped.submit(packet, guard);
      if (loseSubmit) {
        loseSubmit = false;
        throw new Error('test lost committed submit response');
      }
      return result;
    } });
    return Object.freeze({ ...scoped, async fetch(reference, guard) {
      reads++;
      return scoped.fetch(reference, guard);
    }, async acknowledge(reference, guard) {
      const result = await scoped.acknowledge(reference, guard);
      if (loseAck) {
        loseAck = false;
        throw new Error('test lost committed ACK response');
      }
      settled.add(reference.address.envelopeId);
      return result;
    } });
  }

  try {
    let forSender = await transport('sender');
    const forRecipient = await transport('recipient');
    assert.equal(forSender.pending, undefined);
    assert.equal(forRecipient.submit, undefined);
    assert.deepEqual(await forRecipient.pending(), { items: [], nextCursor: null });
    const invalid = { address: { senderProfileId: context.profileId, senderDeviceId: context.senderDeviceId,
      recipientProfileId: context.profileId, recipientDeviceId: context.recipientDeviceId, envelopeId: id() },
    ciphertext: Buffer.from('invalid fixture ciphertext'), expiresAtMs: context.expiresAtMs, routeRevision: context.routeRevision };
    const sender = sessions.get('sender');
    await assert.rejects(sender.submit(invalid), { code: 'DM_RELAY_MAILBOX_INVALID' });
    await assert.rejects(sender.submit({ ...invalid, address: { ...invalid.address, recipientDeviceId: id() } },
      { withSend() { assert.fail('an unselected sibling must never reach the wire handoff'); } }), { code: 'DM_RELAY_MAILBOX_INVALID' });
    const draining = { ...invalid, address: { ...invalid.address, envelopeId: '8'.repeat(64) } };
    for (let attempt = 0; attempt < 2; attempt++) {
      await assert.rejects(sender.submit(draining, { withSend: start => start() }), { code: 'DM_RELAY_MAILBOX_BUSY' });
      assert.equal(sender.requireCurrent(), true);
    }
    const denied = { ...invalid, address: { ...invalid.address, envelopeId: '9'.repeat(64) } };
    await assert.rejects(sender.submit(denied, { withSend: start => start() }), { code: 'DM_RELAY_MAILBOX_DENIED' });
    assert.equal(sender.requireCurrent(), false, 'a transport with rejected credentials is no longer reusable');
    forSender = await transport('sender');
    assert.equal(forSender.requireCurrent(), true);
    return { forSender, forRecipient, transport, submits, counts: () => [reads, settled.size], acceptAck() {},
      resetAndLoseNextAnswers() {
        submits.length = 0;
        settled.clear();
        reads = 0;
        loseSubmit = true;
        loseAck = true;
      },
      async reference(expectedEnvelopeId) {
        const recipient = await session('recipient');
        let cursor = null;
        let pending;
        for (let scanned = 0; scanned < 48; scanned++) {
          const page = await recipient.pending(cursor);
          if (expectedEnvelopeId) {
            const found = page.items.find(item => item.address.envelopeId === expectedEnvelopeId);
            if (found) return found;
          } else if (page.items.length) {
            assert.equal(page.items.length + Number(pending !== undefined), 1, 'expected exactly one pending own-device packet');
            pending = page.items[0];
          }
          if (page.nextCursor === null) {
            assert.ok(pending, 'own-device reference did not appear in the exact scoped queue');
            return pending;
          }
          assert.notEqual(page.nextCursor, cursor, 'own-device fixture queue cursor did not advance');
          cursor = page.nextCursor;
        }
        assert.fail('own-device fixture queue did not converge');
      },
      close() { for (const item of sessions.values()) item.close(); },
    };
  } catch (error) {
    for (const item of sessions.values()) item.close();
    throw error;
  }
}

async function provisionOwnDeviceBundle({ api, replica, clock, exchangePreKey, slot = 0 }) {
  const ecId = 21 + slot * 3;
  const signedId = ecId + 1;
  const pqId = ecId + 2;
  const local = await replica.storage.transaction(tx => readFriendsSignalIdentity(api, tx, replica.local));
  assert.ok(local?.privateKey);
  const oneTime = api.PrivateKey.generate();
  const signed = api.PrivateKey.generate();
  const pq = api.KEMKeyPair.generate();
  const signedPublic = signed.getPublicKey();
  const pqPublic = pq.getPublicKey();
  const signedSignature = local.privateKey.sign(signedPublic.serialize());
  const pqSignature = local.privateKey.sign(pqPublic.serialize());
  const ecPublic = oneTime.getPublicKey();
  const identity = local.privateKey.getPublicKey();
  await replica.storage.transaction(tx => provisionDMSignalPreKeys(tx, replica.local, {
    ec: api.PreKeyRecord.new(ecId, oneTime.getPublicKey(), oneTime),
    signed: api.SignedPreKeyRecord.new(signedId, clock(), signedPublic, signed, signedSignature),
    kyber: api.KyberPreKeyRecord.new(pqId, clock(), pq, pqSignature),
  }));
  const enc = value => Buffer.from(value).toString('base64url');
  const publication = { registrationId: local.registrationId,
    signalPublicKey: enc(identity.serialize()), signedPreKeyId: signedId, signedPreKeyPublic: enc(signedPublic.serialize()),
    signedPreKeySignature: enc(signedSignature), ecPreKeyId: ecId, ecPreKeyPublic: enc(ecPublic.serialize()),
    pqPreKeyId: pqId, pqPreKeyPublic: enc(pqPublic.serialize()), pqPreKeySignature: enc(pqSignature),
  };
  return exchangePreKey ? exchangePreKey(publication)
    : api.PreKeyBundle.new(local.registrationId, 1, ecId, ecPublic, signedId, signedPublic, signedSignature, identity,
      pqId, pqPublic, pqSignature);
}

async function establish({ api, writer, replica, clock, exchangePreKey, bootstrap }) {
  if (bootstrap) return bootstrap();
  const bundle = await provisionOwnDeviceBundle({ api, replica, clock, exchangePreKey });
  const bind = (party, peer) => createDMSignalBinding({ api, local: party.local,
    peer: { ...peer.local, publicKey: api.PublicKey.deserialize(Buffer.from(peer.proof.signalPublicKey, 'base64url')) } });
  const forward = address(writer.local, replica.local);
  const reverse = address(replica.local, writer.local);
  const outbound = bind(writer, replica);
  const inbound = bind(replica, writer);
  const initial = Buffer.from('confirmed own devices native fixture');
  const first = await writer.storage.transaction(async tx => {
    await outbound(tx).prepareSession(bundle);
    return outbound(tx).encryptMessage(forward, initial);
  });
  assert.equal(first[0], api.CiphertextMessageType.PreKey);
  assert.deepEqual(await replica.storage.transaction(tx => inbound(tx).decryptMessage(forward, first)), initial);
  const reply = await replica.storage.transaction(tx => inbound(tx).encryptMessage(reverse, initial, { requireWhisper: true }));
  assert.deepEqual(await writer.storage.transaction(tx => outbound(tx).decryptMessage(reverse, reply)), initial);
  await assert.rejects(replica.storage.transaction(tx => inbound(tx).decryptMessage(forward, first, { requireFreshSession: true })),
    /requires a fresh Signal session/);
}

async function exerciseTemporaryRelationship({ api, writer, replica, root, profile, clock, sender, receiver, send, receive, pending,
  crossed = false, review, pinnedClosure = false, room }) {
  const { profileId } = profile;
  const peer = identity();
  const peerId = friendsProfileIdForRoot(peer.deviceKey);
  const issuedAtMs = clock() - 3_000;
  const acceptedAtMs = issuedAtMs + 1_000;
  async function signedEpisodeRequest(signer, acceptor, senderProfileId, recipientProfileId) {
    const request = preparePrivateFriendRequest({ requestId: id(), senderProfileId, senderRoot: signer.deviceKey,
      recipientProfileId, issuedAtMs, expiresAtMs: issuedAtMs + 60_000 });
    const requestProof = { ...request.proof, signature: signFrame(signer.privateKey, request.frame) };
    const { request: checked } = await verifyPrivateFriendRequest({ proof: requestProof, expectedSenderProfileId: senderProfileId,
      expectedRecipientProfileId: recipientProfileId, pinnedSenderRoot: signer.deviceKey, nowMs: issuedAtMs });
    assert.ok(checked);
    const acceptance = preparePrivateFriendResolution({ request: checked, kind: 'accept', actorProfileId: recipientProfileId,
      actorRoot: acceptor.deviceKey, issuedAtMs: acceptedAtMs });
    return { row: { ...checked, status: 'accepted' }, request: requestProof,
      acceptance: { ...acceptance.proof, signature: signFrame(acceptor.privateKey, acceptance.frame) } };
  }
  const proofs = [await signedEpisodeRequest(root, peer, profileId, peerId)];
  if (crossed) proofs.push(await signedEpisodeRequest(peer, root, peerId, profileId));
  proofs.sort((a, b) => a.row.requestId < b.row.requestId ? -1 : 1);
  const pair = { localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0, revision: 1,
    changedAtMs: acceptedAtMs, friendSinceMs: acceptedAtMs, requests: proofs.map(({ row }) => row) };
  const sourcePairs = new FriendsPairStore({ storage: writer.storage, localProfileId: profileId });
  const targetPairs = new FriendsPairStore({ storage: replica.storage, localProfileId: profileId });
  await writer.storage.transaction(async tx => {
    assert.equal(await sourcePairs.compareAndSetPairFromTransaction(tx, profileId, peerId, null,
      { peerRoot: peer.deviceKey, peerTrust: 'tofu', pair }), true);
    const scope = { localProfileId: profileId, peerProfileId: peerId, pair, nowMs: clock() };
    for (const { request, acceptance } of proofs) {
      assert.equal(await saveFriendsRelationshipRequestFromTransaction(tx, { ...scope, proof: request }), true);
      assert.equal(await saveFriendsRelationshipAcceptanceFromTransaction(tx, { ...scope, proof: acceptance }), true);
    }
  });
  const relationship = { peerId, localRoot: profile.profileKey, peerRoot: peer.deviceKey, requireCurrent: () => true };
  const outgoing = createDMOwnDeviceSync({ api, storage: writer.storage, capability: sender, clock, relationship });
  const incoming = createDMOwnDeviceSync({ api, storage: replica.storage, capability: receiver, clock,
    relationship: crossed ? { localRoot: profile.profileKey, requireCurrent: () => true } : relationship });
  const expiresAtMs = Math.min(clock() + 20_000, sender.context.expiresAtMs - 1);
  const publication = await outgoing.planRelationship({ expiresAtMs });
  assert.equal(publication.status, 'stage');
  assert.deepEqual(await outgoing.stageRelationship(publication), { status: 'staged', revision: 1 });
  const queued = await outgoing.readRelationshipSubmission(publication.operationId);
  assert.equal(queued.status, 'queued');
  assert.deepEqual(await outgoing.sendPending({ transport: send }), { status: 'relay-accepted', revision: 1 });
  assert.deepEqual(await outgoing.planRelationship({ expiresAtMs }), { status: 'settled' });
  const [reference] = await pending();
  assert.deepEqual(reference, queued.reference);
  assert.deepEqual(await incoming.receive({ reference, transport: receive }), { status: 'staged', acknowledged: true });
  assert.deepEqual(await incoming.receive({ reference, transport: receive }), { status: 'duplicate', acknowledged: true });
  const { senderDeviceId, recipientDeviceId, rosterHead, routeRevision, temporaryRoom } = receiver.context;
  const lookup = { storage: replica.storage, localProfileId: profileId, peerProfileId: peerId,
    localRoot: profile.profileKey, peerRoot: peer.deviceKey, context: { ...temporaryRoom, senderDeviceId, recipientDeviceId, rosterHead, routeRevision }, nowMs: clock() };
  const staged = await replica.storage.transaction(tx => readStagedFriendsRelationshipEvidenceFromTransaction(tx, lookup));
  assert.deepEqual(staged.evidence, { episodeId: acceptedFriendsEpisode(pair, profileId, peerId),
    requests: proofs.map(({ request, acceptance }) => crossed ? { request } : { request, acceptance }) });
  const { signal } = new AbortController();
  let allowed = true;
  const access = { storage: replica.storage, capability: receiver, localRoot: profile.profileKey,
    peerRoot: peer.deviceKey, signal, requireCurrent: () => allowed, clock };
  assert.deepEqual(await withCurrentStagedFriendsRelationship(access, (_tx, verified) => verified), staged);
  if (review) {
    assert.deepEqual(await listCurrentStagedFriendsRelationships(access), [staged]);
    await review(peerId);
  }
  assert.equal(await withCurrentStagedFriendsRelationship({ ...access, capability: { ...receiver } }, () => assert.fail()), null);
  assert.equal(await withCurrentStagedFriendsRelationship(access, async (tx, _verified, current) => {
    assert.equal(current(), true);
    await tx.putState('fixture-sibling-activation', peerId, Buffer.from('rollback'));
    allowed = false;
  }), null);
  assert.equal(await replica.storage.transaction(tx => tx.getState('fixture-sibling-activation', peerId)), null);
  assert.equal(await targetPairs.readPair(profileId, peerId), null, 'historical proof does not authorize a live pair');
  const secondPublication = { ...publication, operationId: randomBytes(16).toString('hex'), expectedRevision: 1 };
  assert.deepEqual(await outgoing.stageRelationship(secondPublication), { status: 'staged', revision: 2 });
  await writer.storage.transaction(async tx => {
    const previous = await sourcePairs.readPairFromTransaction(tx, profileId, peerId);
    const now = clock();
    const action = pinnedClosure && crossed ? 'remove' : 'block';
    const closed = pinnedClosure
      ? applyFriendshipEvent({ localProfileId: profileId, peerProfileId: peerId,
        previous: pair, nowMs: now, maximumRequests: 2,
        event: { kind: action, actorProfileId: profileId, expectedRevision: pair.revision } }).nextState
      : { ...pair, revision: 2, changedAtMs: now, closedThroughMs: now, blocked: true,
        friendSinceMs: null, requests: pair.requests.map(row => ({ ...row, status: 'closed' })) };
    assert.ok(closed);
    assert.equal(await sourcePairs.compareAndSetPairFromTransaction(tx, profileId, peerId, previous,
      { ...previous, pair: closed }), true);
    if (pinnedClosure) assert.deepEqual(await recordLocalFriendsClosureFromTransaction(tx, {
      localProfileId: profileId, peerProfileId: peerId, previous: pair, next: closed,
      action, nowMs: now, temporaryRooms: [{ ...room,
        expiresAtMs: Math.min(sender.context.expiresAtMs, now + 20_000) }],
    }), { queued: true });
    await clearFriendsRelationshipProofFromTransaction(tx, { localProfileId: profileId, peerProfileId: peerId });
  });
  assert.notEqual((await outgoing.sendPending({ transport: send })).status, 'relay-accepted');
  assert.deepEqual(await pending(), [], 'blocked proof must not leave the sender');
  if (pinnedClosure) {
    const episodeId = acceptedFriendsEpisode(pair, profileId, peerId);
    const closure = createDMOwnDeviceSync({ api, storage: writer.storage, capability: sender, clock,
      relationship: { peerId, localRoot: profile.profileKey, requireCurrent: () => true,
        closure: { episodeId, action: crossed ? 'remove' : 'block' }, temporaryRoom: room } });
    const recipient = createDMOwnDeviceSync({ api, storage: replica.storage, capability: receiver, clock,
      relationship: { localRoot: profile.profileKey, requireCurrent: () => true } });
    const plan = await closure.planClosure({ expiresAtMs: Math.min(clock() + 10_000, sender.context.expiresAtMs - 1) });
    assert.equal(plan.status, 'stage');
    assert.deepEqual(await closure.stageClosure(plan), { status: 'staged', revision: 1 });
    assert.deepEqual(await closure.sendPending({ transport: send }), { status: 'relay-accepted', revision: 1 });
    const [reference] = await pending();
    assert.ok(reference, 'the pinned Relay must deliver the exact post-block own-device closure');
    assert.deepEqual(await recipient.receive({ reference, transport: receive }), { status: 'tombstoned', acknowledged: true });
    assert.deepEqual(await recipient.receive({ reference, transport: receive }), { status: 'duplicate', acknowledged: true });
    assert.equal(await targetPairs.readPair(profileId, peerId), null);
    assert.equal(await replica.storage.transaction(async tx => {
      const allows = await readFriendsClosureImportGuardFromTransaction(tx, { localProfileId: profileId });
      return allows({ peerProfileId: peerId, episodeId });
    }), false, 'a delivered closure must prevent later acceptance of the staged episode');
  }
}

async function exerciseTemporaryOwnDevice({ api, writer, replica, mainDevice, ownDevice, root, profile, clock }) {
  if (mainDevice.deviceId > ownDevice.deviceId) {
    [mainDevice, ownDevice] = [ownDevice, mainDevice];
    [writer, replica] = [replica, writer];
  }
  const expiresAtMs = clock() + 40_000;
  const route = { relayId: id(), generationId: id() };
  const room = Object.freeze({ ...route, serverId: randomBytes(16).toString('hex'), authorityId: id() });
  const makeCapability = (party, peer, peerDevice, role, fields = {}) => {
    const capability = issueTemporaryOwnDeviceSyncCapability({ api, profileId: profile.profileId, deviceId: party.local.deviceId, role,
      peerDevice: { deviceId: peerDevice.deviceId, deviceKey: peerDevice.deviceKey, rosterHead: party.rosterHead, expiresAtMs },
      transport: { route: { ...route, ...fields.route }, preKeyScope: { authorityId: room.authorityId } },
      permission: { rosterHead: party.rosterHead, routeRevision: fields.routeRevision ?? 1, expiresAtMs, peerSignalProof: peer.proof },
      clock, requireCurrent: () => true, withCurrent: work => work(() => true),
      decisionOwnerDeviceId: mainDevice.deviceId, approvalDigest: fields.approvalDigest ?? 'e'.repeat(64),
      category: fields.category ?? 'nickname', friendshipCategoryApproved: fields.category === 'friendship',
      nicknameCategoryApproved: fields.category === undefined || fields.category === 'nickname' });
    assert.ok(capability);
    return capability;
  };
  const writerSend = makeCapability(writer, replica, ownDevice, 'sender');
  const writerReceive = makeCapability(writer, replica, ownDevice, 'recipient');
  const replicaSend = makeCapability(replica, writer, mainDevice, 'sender');
  const replicaReceive = makeCapability(replica, writer, mainDevice, 'recipient');
  const textSend = makeCapability(writer, replica, ownDevice, 'sender', { category: 'text-history' });
  const textReceive = makeCapability(writer, replica, ownDevice, 'recipient', { category: 'text-history' });
  const historyScope = { peerId: id(), episodeId: id(), transferId: randomBytes(16).toString('hex'),
    requireCurrent: () => true, reviewedText: { snapshotDigest: id(), rowCount: 1, expiresAtMs,
      selectedKeys: ['incoming.' + id()] } };
  assert.throws(() => createDMOwnDeviceSync({ api, storage: writer.storage, capability: writerSend, clock,
    history: historyScope }), /Invalid protected own-device sync record/);
  assert.throws(() => createDMOwnDeviceSync({ api, storage: writer.storage, capability: textSend, clock,
    history: { ...historyScope, episodeId: undefined } }), /Invalid protected own-device sync record/);
  const textSync = createDMOwnDeviceSync({ api, storage: writer.storage, capability: textSend, clock, history: historyScope });
  assert.equal(typeof textSync.stageHistoryText, 'function');
  assert.throws(() => createDMOwnDeviceBootstrap({ api, storage: writer.storage, forward: textSend,
    reverse: writerReceive, clock }), /Invalid protected own-device Signal bootstrap/);
  assert.equal(typeof createDMOwnDeviceBootstrap({ api, storage: writer.storage, forward: textSend,
    reverse: textReceive, clock }).stage, 'function');
  const nextScope = { route: { generationId: id() } };
  const successorSend = makeCapability(writer, replica, ownDevice, 'sender', nextScope);
  const successorReceive = makeCapability(writer, replica, ownDevice, 'recipient', nextScope);
  const renewedSend = makeCapability(writer, replica, ownDevice, 'sender', { routeRevision: 3 });
  const renewedReceive = makeCapability(writer, replica, ownDevice, 'recipient', { routeRevision: 3 });
  const bootstrap = (party, forward, reverse) => createDMOwnDeviceBootstrap({ api, storage: party.storage, forward, reverse, clock });
  const initiator = bootstrap(writer, writerSend, writerReceive);
  const responder = bootstrap(replica, replicaReceive, replicaSend);
  assert.throws(() => bootstrap(writer, writerSend, successorReceive), /Invalid protected own-device Signal bootstrap/);
  assert.throws(() => bootstrap(writer, writerSend, renewedReceive), /Invalid protected own-device Signal bootstrap/);
  const makeSync = (party, capability) => createDMOwnDeviceSync({ api, storage: party.storage, capability, clock });
  const sender = makeSync(writer, writerSend);
  const receiver = makeSync(replica, replicaReceive);
  const nickname = { operationId: randomBytes(16).toString('hex'), expectedRevision: 0, nickname: 'Confirmed temporary nickname',
    expiresAtMs: expiresAtMs - 1000 };
  assert.deepEqual(await sender.stageNickname(nickname), { status: 'unavailable' });
  const bundle = await provisionOwnDeviceBundle({ api, replica, clock });
  function mailbox(context, offered = bundle) {
    const messages = localMailbox(context);
    messages.acceptAck();
    const send = { ...messages.forSender, submit: (packet, guard) => messages.forSender.submit({ ...packet, ciphertext: Buffer.from(packet.ciphertext) }, guard),
      async claimSignalPreKey(_attempt, { withSend }) { await withSend(() => {}); return { bundle: offered, expiresAtMs }; } };
    return { messages, send, receive: messages.forRecipient };
  }
  const forward = mailbox(writerSend.context);
  const reverse = mailbox(replicaSend.context);
  assert.deepEqual(await initiator.stage({ transport: forward.send, expiresAtMs: nickname.expiresAtMs }), { status: 'staged' });
  assert.deepEqual(await initiator.sendPending({ transport: forward.send }), { status: 'retry' });
  assert.deepEqual(await initiator.sendPending({ transport: forward.send }), { status: 'relay-accepted' });
  const mismatched = { category: 'friendship' };
  const wrongReceive = makeCapability(replica, writer, mainDevice, 'recipient', mismatched);
  const wrongSend = makeCapability(replica, writer, mainDevice, 'sender', mismatched);
  assert.deepEqual(await bootstrap(replica, wrongReceive, wrongSend).receive({
    reference: forward.messages.reference(), transport: forward.receive }), { status: 'retry' },
  'an authenticated peer choosing another category cannot confirm the Signal transcript');
  assert.deepEqual(await responder.receive({ reference: forward.messages.reference(), transport: forward.receive }), { status: 'confirmation-staged' });
  assert.deepEqual(await responder.sendPending({ transport: reverse.send }), { status: 'retry' });
  assert.deepEqual(await responder.sendPending({ transport: reverse.send }), { status: 'relay-accepted' });
  assert.deepEqual(await initiator.receive({ reference: reverse.messages.reference(), transport: reverse.receive }), { status: 'confirmed' });
  const peerKey = readOwnDeviceSyncAuthority(writerSend).publicKey;
  const signalBinding = createDMSignalBinding({ api, local: writer.local, peer: { ...replica.local, publicKey: peerKey } });
  await writer.storage.transaction(async tx => {
    assert.equal(await signalBinding(tx).hasCurrentSession(), false, 'public ratchet unaffected');
    const binding = readOwnDeviceSyncAuthority(writerSend).consentBinding;
    assert.equal(await signalBinding(ownDeviceSignalState(tx, writerSend.context, binding)).hasCurrentSession(), true);
    assert.equal(await signalBinding(ownDeviceSignalState(tx, successorSend.context, binding)).hasCurrentSession(), false);
    assert.equal(await signalBinding(ownDeviceSignalState(tx, renewedSend.context, binding)).hasCurrentSession(), false);
  });
  assert.deepEqual(await bootstrap(writer, successorSend, successorReceive).status(), { status: 'none' });
  assert.deepEqual(await bootstrap(writer, renewedSend, renewedReceive).status(), { status: 'none' });
  assert.deepEqual(await sender.stageNickname(nickname), { status: 'staged', revision: 1 });
  assert.deepEqual(await sender.sendPending({ transport: { ...forward.send, context: successorSend.context } }), { status: 'unavailable' });
  assert.deepEqual(await sender.sendPending({ transport: forward.send }), { status: 'relay-accepted', revision: 1 });
  assert.equal(forward.messages.submits.at(-1)[0], api.CiphertextMessageType.Whisper);
  assert.deepEqual(await receiver.receive({ reference: forward.messages.reference(), transport: forward.receive }), { status: 'applied', acknowledged: true });
  assert.deepEqual(await receiver.readNickname(), { status: 'ready', nickname: nickname.nickname, revision: 1 });
  const friendship = { category: 'friendship' };
  const friendSender = makeCapability(writer, replica, ownDevice, 'sender', friendship);
  const friendWriterReceive = makeCapability(writer, replica, ownDevice, 'recipient', friendship);
  const friendReplicaSend = makeCapability(replica, writer, mainDevice, 'sender', friendship);
  const friendRecipient = makeCapability(replica, writer, mainDevice, 'recipient', friendship);
  const friendInitiator = bootstrap(writer, friendSender, friendWriterReceive);
  const friendResponder = bootstrap(replica, friendRecipient, friendReplicaSend);
  const friendBundle = await provisionOwnDeviceBundle({ api, replica, clock, slot: 1 });
  const friendForward = mailbox(friendSender.context, friendBundle);
  const friendReverse = mailbox(friendReplicaSend.context, friendBundle);
  assert.deepEqual(await friendInitiator.stage({ transport: friendForward.send, expiresAtMs: nickname.expiresAtMs }), { status: 'staged' });
  assert.deepEqual(await friendInitiator.sendPending({ transport: friendForward.send }), { status: 'retry' });
  assert.deepEqual(await friendInitiator.sendPending({ transport: friendForward.send }), { status: 'relay-accepted' });
  assert.deepEqual(await friendResponder.receive({ reference: friendForward.messages.reference(), transport: friendForward.receive }), { status: 'confirmation-staged' });
  assert.deepEqual(await friendResponder.sendPending({ transport: friendReverse.send }), { status: 'retry' });
  assert.deepEqual(await friendResponder.sendPending({ transport: friendReverse.send }), { status: 'relay-accepted' });
  assert.deepEqual(await friendInitiator.receive({ reference: friendReverse.messages.reference(), transport: friendReverse.receive }), { status: 'confirmed' });
  const offerForward = mailbox(textSend.context, await provisionOwnDeviceBundle({ api, replica, clock, slot: 2 }));
  const replicaTextReceive = makeCapability(replica, writer, mainDevice, 'recipient', { category: 'text-history' });
  const replicaTextSend = makeCapability(replica, writer, mainDevice, 'sender', { category: 'text-history' });
  const offerReverse = mailbox(replicaTextSend.context);
  const textInitiator = bootstrap(writer, textSend, textReceive);
  const textResponder = bootstrap(replica, replicaTextReceive, replicaTextSend);
  assert.deepEqual(await textInitiator.stage({ transport: offerForward.send, expiresAtMs: nickname.expiresAtMs }), { status: 'staged' });
  assert.deepEqual(await textInitiator.sendPending({ transport: offerForward.send }), { status: 'retry' });
  assert.deepEqual(await textInitiator.sendPending({ transport: offerForward.send }), { status: 'relay-accepted' });
  assert.deepEqual(await textResponder.receive({ reference: offerForward.messages.reference(), transport: offerForward.receive }),
    { status: 'confirmation-staged' });
  assert.deepEqual(await textResponder.sendPending({ transport: offerReverse.send }), { status: 'retry' });
  assert.deepEqual(await textResponder.sendPending({ transport: offerReverse.send }), { status: 'relay-accepted' });
  assert.deepEqual(await textInitiator.receive({ reference: offerReverse.messages.reference(), transport: offerReverse.receive }),
    { status: 'confirmed' });
  const transferOffer = { category: 'text-history', peerId: id(), episodeId: id(),
    transferId: randomBytes(16).toString('hex'), snapshotDigest: id(), rowCount: 1 };
  let offerAuthorized = true;
  const offerHeld = new WeakMap();
  const offerSender = createDMOwnDeviceSync({ api, storage: writer.storage, capability: textSend, clock,
    offer: { requireCurrent: () => true, capture: async tx => {
      offerHeld.set(tx, () => offerAuthorized);
      return transferOffer;
    }, check: tx => offerHeld.get(tx)?.() === true } });
  assert.deepEqual(await offerSender.stageOffer({ operationId: randomBytes(16).toString('hex'), expectedRevision: 0,
    expiresAtMs: nickname.expiresAtMs }), { status: 'staged', revision: 1 });
  offerAuthorized = false;
  assert.equal((await offerSender.sendPending({ transport: offerForward.send })).status, 'unavailable');
  assert.equal((await offerForward.receive.pending(null)).items.length, 0);
  offerAuthorized = true;
  assert.deepEqual(await offerSender.sendPending({ transport: offerForward.send }),
    { status: 'relay-accepted', revision: 1 });
  assert.equal((await offerForward.receive.pending(null)).items.length, 1);
  await exerciseTemporaryRelationship({ api, writer, replica, root, profile, clock, sender: friendSender, receiver: friendRecipient,
    send: friendForward.send, receive: friendForward.receive, pending: async () => (await friendForward.receive.pending(null)).items });
  await exerciseTemporaryClosure({ api, writer, replica, profile, clock, sender: friendSender, receiver: friendRecipient, room });
  await writer.storage.close();
  writer.storage = writer.open('open');
  assert.equal((await bootstrap(writer, writerSend, writerReceive).status()).status, 'ready');
  assert.deepEqual(await bootstrap(writer, successorSend, successorReceive).status(), { status: 'none' });
  assert.deepEqual(await bootstrap(writer, renewedSend, renewedReceive).status(), { status: 'none' });
  const successor = makeSync(writer, successorSend);
  assert.deepEqual(await successor.stageNickname(nickname), { status: 'unavailable' });
  assert.deepEqual(await successor.sendPending({ transport: forward.send }), { status: 'unavailable' });
  console.log('PASS opaque temporary own-device Signal bootstrap, nickname and staged relationship; no ratchet reuse on new generation or reapproval');
}

async function exerciseTemporaryClosure({ api, writer, replica, profile, clock, sender, receiver, room }) {
  const { profileId, profileKey: localRoot } = profile;
  const peer = identity();
  const peerProfileId = friendsProfileIdForRoot(peer.deviceKey);
  const start = clock();
  let observedAt = start;
  const now = () => observedAt;
  const relationship = { localProfileId: profileId, peerProfileId };
  const pair = { ...relationship, revision: 1, blocked: false, closedThroughMs: 0, friendSinceMs: start - 1000,
    changedAtMs: start - 1000, requests: [{ requestId: id(), requestDigest: id(), senderProfileId: profileId,
      recipientProfileId: peerProfileId, issuedAtMs: start - 1500, expiresAtMs: start + 5000, status: 'accepted' }] };
  const episodeId = acceptedFriendsEpisode(pair, profileId, peerProfileId);
  const snapshot = { peerRoot: peer.deviceKey, peerTrust: 'tofu', pair };
  for (const party of [writer, replica]) {
    const pairs = new FriendsPairStore({ storage: party.storage, localProfileId: profileId });
    assert.equal(await pairs.compareAndSetPair(profileId, peerProfileId, null, snapshot), true);
  }
  const previous = pair;
  const action = 'block';
  const { nextState: next } = applyFriendshipEvent({ ...relationship, previous, nowMs: now(), maximumRequests: 1,
    event: { kind: action, actorProfileId: profileId, expectedRevision: pair.revision } });
  await writer.storage.transaction(async tx => {
    const pairs = new FriendsPairStore({ storage: writer.storage, localProfileId: profileId });
    assert.equal(await pairs.compareAndSetPairFromTransaction(tx, profileId, peerProfileId, snapshot, { ...snapshot, pair: next }), true);
    assert.deepEqual(await recordLocalFriendsClosureFromTransaction(tx, { ...relationship, previous, next, action, nowMs: now(),
      temporaryRooms: [{ ...room, expiresAtMs: start + 10_000 }] }), { queued: true });
  });
  const senderOptions = { api, storage: writer.storage, capability: sender, clock: now, relationship: {
    peerId: peerProfileId, localRoot, requireCurrent: () => true, closure: { episodeId, action }, temporaryRoom: room,
  } };
  assert.throws(() => createDMOwnDeviceSync({ ...senderOptions,
    relationship: { ...senderOptions.relationship, temporaryRoom: { ...room, authorityId: id() } } }), /Invalid protected/);
  const engine = createDMOwnDeviceSync(senderOptions);
  const notifications = [];
  function makeReceiver() {
    return createDMOwnDeviceSync({ api, storage: replica.storage, capability: receiver, clock: now, relationship: {
      localRoot, requireCurrent: () => true, onRelationshipClosed: (...args) => { notifications.push(args); },
    } });
  }
  let incoming = makeReceiver();
  const relay = localMailbox(sender.context);
  const first = await engine.planClosure({ expiresAtMs: start + 1000 });
  assert.equal(first.status, 'stage');
  assert.deepEqual(await engine.stageClosure(first), { status: 'staged', revision: 1 });
  assert.deepEqual(await engine.sendPending({ transport: relay.forSender }), { status: 'retry' });
  assert.deepEqual(await engine.planClosure({ expiresAtMs: start + 2000 }), { status: 'queued' });
  assert.deepEqual(await engine.sendPending({ transport: relay.forSender }), { status: 'relay-accepted', revision: 1 });
  assert.deepEqual(relay.submits[0], relay.submits[1], 'ambiguous submit retries exact Signal ciphertext');
  const reference = relay.reference();
  assert.deepEqual(await incoming.receive({ reference, transport: relay.forRecipient }), { status: 'retry' });
  let pairs = new FriendsPairStore({ storage: replica.storage, localProfileId: profileId });
  const applied = await pairs.readPair(profileId, peerProfileId);
  assert.equal(applied.pair.blocked, true);
  assert.equal(acceptedFriendsEpisode(applied.pair, profileId, peerProfileId), null);
  assert.deepEqual(notifications, [[profileId, peerProfileId]]);
  await replica.storage.close();
  replica.storage = replica.open('open');
  incoming = makeReceiver();
  relay.acceptAck();
  assert.deepEqual(await incoming.receive({ reference, transport: relay.forRecipient }), { status: 'duplicate', acknowledged: true });
  assert.deepEqual(relay.counts(), [1, 1], 'lost ACK retries without fetching or advancing the ratchet again');
  assert.deepEqual(await engine.planClosure({ expiresAtMs: start + 2000 }), { status: 'settled' });
  observedAt = reference.expiresAtMs;
  const later = await engine.planClosure({ expiresAtMs: observedAt + 1000 });
  assert.equal(later.status, 'stage');
  assert.notEqual(later.operationId, first.operationId);
  assert.deepEqual(await engine.stageClosure(later), { status: 'staged', revision: 2 });
  assert.deepEqual(await engine.sendPending({ transport: relay.forSender }), { status: 'relay-accepted', revision: 2 });
  assert.notEqual(relay.reference().address.envelopeId, reference.address.envelopeId);
  assert.deepEqual(await incoming.receive({ reference: relay.reference(), transport: relay.forRecipient }),
    { status: 'duplicate', acknowledged: true });
  pairs = new FriendsPairStore({ storage: replica.storage, localProfileId: profileId });
  assert.deepEqual(await pairs.readPair(profileId, peerProfileId), applied);
  assert.deepEqual(notifications, [[profileId, peerProfileId]]);
  console.log('PASS native temporary closure binds the exact episode, survives failed Relay ACK and never unblocks on replay');
}

// Test-only original author source and freshness replies. Transport, protected
// jobs, Signal state, Relay and importer are the ordinary production path.
async function exerciseLiveOriginalAuthor({ api, writer, replica, root, profile, clock, signal,
  choiceScope, forward, reverse, requireCurrent, queueInteractive, originals,
  action, openSync, restartProtected, ready }) {
  const batches = process.env.PAWTALK_QUALIFY_OWN_INTERACTIVE_BATCHES === '1';
  const peer = identity();
  const peerId = friendsProfileIdForRoot(peer.deviceKey);
  const issuedAtMs = clock() - 3_000;
  const acceptedAtMs = issuedAtMs + 1_000;
  const request = preparePrivateFriendRequest({ requestId: id(), senderProfileId: profile.profileId,
    senderRoot: root.deviceKey, recipientProfileId: peerId, issuedAtMs, expiresAtMs: issuedAtMs + 60_000 });
  const signed = { ...request.proof, signature: signFrame(root.privateKey, request.frame) };
  const { request: checked } = await verifyPrivateFriendRequest({ proof: signed,
    expectedSenderProfileId: profile.profileId, expectedRecipientProfileId: peerId,
    pinnedSenderRoot: root.deviceKey, nowMs: issuedAtMs });
  assert.ok(checked);
  const pair = { localProfileId: profile.profileId, peerProfileId: peerId, blocked: false,
    closedThroughMs: 0, revision: 1, changedAtMs: acceptedAtMs, friendSinceMs: acceptedAtMs,
    requests: [{ ...checked, status: 'accepted' }] };
  const episodeId = acceptedFriendsEpisode(pair, profile.profileId, peerId);
  assert.match(episodeId, /^[a-f0-9]{64}$/);
  const choices = new Map();
  const approvals = new Map();
  for (const [party, other] of [[writer, replica], [replica, writer]]) {
    const pairs = new FriendsPairStore({ storage: party.storage, localProfileId: profile.profileId });
    assert.equal(await pairs.compareAndSetPair(profile.profileId, peerId, null,
      { peerRoot: peer.deviceKey, peerTrust: 'tofu', pair }), true);
    const selected = await readTemporaryOwnDeviceSelection(choiceScope(party));
    assert.equal(selected.choice.status, 'active');
    assert.equal(selected.choice.approval.category, 'poll');
    const choice = selected.choice.approval;
    choices.set(party, choice);
    approvals.set(party, { profileId: profile.profileId, deviceId: party.local.deviceId,
      peerDeviceId: other.local.deviceId, category: 'poll', consentDigest: choice.digest,
      rosterHead: forward.sender.capability.context.rosterHead,
      relayId: forward.sender.capability.context.temporaryRoom.relayId,
      generationId: forward.sender.capability.context.temporaryRoom.generationId,
      expiresAtMs: choice.permissionExpiresAtMs });
  }
  const originAuthorization = id();
  const peerDeviceId = id();
  const authoredFor = storage => createDMInteractiveOutbox({ storage: storage.delivery(() =>
    ({ encryptMessage: async () => Buffer.from([2, 1, 3]) })), profileId: profile.profileId,
    deviceId: writer.local.deviceId, now: clock, requireCurrent, limits: {
      maxPayloadBytes: 4096, maxPendingEnvelopes: 16,
      journal: { maxEventBytes: 2048, maxEvents: 64, maxJournalBytes: 8192 } },
    authorizePeer: ({ address }) => address.recipientProfileId === peerId && address.recipientDeviceId === peerDeviceId
      ? { originAuthorization, recipientAuthorization: id(), allowDefinitionV2: true } : null,
    resolveObject: () => null,
    queueOwnOriginal: (tx, original) => queueCurrentOwnInteractiveAuthorEventFromTransaction(tx,
      { storage: writer.storage, profileId: profile.profileId, deviceId: writer.local.deviceId,
        original, nowMs: clock() }) });
  const authored = authoredFor(writer.storage);
  originals.set(writer, authored);
  async function stagePoll(number) {
    assert.deepEqual(await authored.stageCreate({ targetDeviceIds: [peerDeviceId], peerId,
      creation: { kind: 'poll', title: `Pinned original poll ${number}`, options: ['A', 'B'], showInterim: false },
      operationId: randomBytes(16).toString('hex'), expiresAtMs: clock() + 300_000,
      expectedPairRevision: 1, requireCurrent }), { status: 'staged', historyChanged: true });
  }
  for (let number = 1; number <= (batches ? 8 : 1); number++) await stagePoll(number);
  const firstPage = await writer.storage.transaction(tx =>
    authored.listLocalAuthoredSourcesFromTransaction(tx, { peerId, category: 'poll' }));
  const { sources: [{ source } = {}] } = firstPage;
  assert.ok(source, 'the at-origin source remains in the native protected store');
  assert.equal(firstPage.sources.length, batches ? 8 : 1);
  const expected = new Map(firstPage.sources.map(({ source: item }) => [item.body.event.id, item]));
  const { scope, body } = source;
  const event = body.event;
  assert.deepEqual(await queueInteractive(writer, peerId, 'sender', 'poll'),
    { status: 'queued', pendingEvents: batches ? 8 : 1, hasMore: false });
  assert.deepEqual(await queueInteractive(replica, peerId, 'recipient', 'poll'),
    { status: 'queued', pendingEvents: 0, hasMore: false });
  let lastSource;
  if (batches) {
    await stagePoll(9); // This original arrives after the first bounded batch starts.
    const next = await writer.storage.transaction(tx =>
      authored.listLocalAuthoredSourcesFromTransaction(tx, { peerId, category: 'poll', after: firstPage.cursor }));
    assert.equal(next.sources.length, 1);
    lastSource = next.sources[0].source;
    expected.set(lastSource.body.event.id, lastSource);
    assert.equal((await writer.storage.transaction(tx => listOwnInteractiveAuthorJobsFromTransaction(tx,
      { profileId: profile.profileId, deviceId: writer.local.deviceId, nowMs: clock() }))).length, 8,
    'an original authored after the batch starts stays protected for the next consent');
  }
  const job = (await writer.storage.transaction(tx => listOwnInteractiveAuthorJobsFromTransaction(tx,
    { profileId: profile.profileId, deviceId: writer.local.deviceId, nowMs: clock() })))[0];
  assert.ok(job && expected.has(job.body.event.id), 'the protected job matches one indexed original');
  const peerAuthor = identity();
  const peerRoster = roster(peer, peerAuthor, [peerAuthor], clock() + 300_000);
  const peerRosterFrame = friendsRosterRecordFrame(peer.deviceKey,
    createHash('sha256').update(friendsRosterWriterFrame(peer.deviceKey, peerRoster.approval))
      .update(Buffer.from(peerRoster.approval.signature, 'base64url')).digest('hex'), peerRoster.record);
  const peerRosterHead = createHash('sha256').update(peerRosterFrame)
    .update(Buffer.from(peerRoster.record.signature, 'base64url')).digest('hex');
  const lifecycleScope = { profileId: profile.profileId, peerId, episodeId };
  const origin = { version: 1, ...lifecycleScope, rosterHead: peerRosterHead,
    rosterRevision: peerRoster.record.revision, authorDeviceId: peerAuthor.deviceId,
    authorsDigest: sha(Buffer.from(JSON.stringify(peerRoster.record.devices))) };
  const signedOrigin = { ...origin, signature: signFrame(peerAuthor.privateKey, originFrame(origin)) };
  for (const party of [writer, replica]) {
    assert.equal(await party.storage.transaction(tx => captureLifecycleAuthorsFromTransaction(tx,
      { ...lifecycleScope, rosterProof: peerRoster, origin: signedOrigin, expectedRosterHead: peerRosterHead,
        nowMs: clock(), requireCurrent })), true, 'signed peer origin must seed the protected author ledger');
  }
  const freshness = new Map([[writer.storage, createLifecycleFreshness({ storage: writer.storage, clock })],
    [replica.storage, createLifecycleFreshness({ storage: replica.storage, clock })]]);
  const lastAuthorized = new Map();
  const requestFreshness = async input => {
    const service = freshness.get(input.storage);
    assert.ok(service && requireCurrent());
    assert.equal(input.episodeId, episodeId);
    const challenge = service.start({ ...input, requireCurrent });
    assert.ok(challenge);
    const bound = await input.storage.transaction(tx => service.bindRoster(tx, challenge, lifecycleScope));
    assert.equal(bound.rosterHead, peerRosterHead);
    const beforeReply = await input.storage.transaction(tx => service.authorizeEpisode(tx,
      { ...input, nowMs: clock() }));
    if (!lastAuthorized.has(input.storage)) assert.equal(beforeReply, null,
      'a challenge without the signed author reply cannot authorize transfer');
    const response = { version: 1, ...lifecycleScope, deviceId: peerAuthor.deviceId,
      rosterHead: peerRosterHead, challengeId: bound.id,
      contextDigest: lifecycleContextDigest(input), sequence: 0,
      state: 'open', stateDigest: sha(Buffer.from('fixture-open-state')) };
    const signed = { ...response, signature: signFrame(peerAuthor.privateKey, proofFrame(response)) };
    assert.equal(await input.storage.transaction(tx => service.recordResponse(tx,
      { response: signed, nowMs: clock(), requireCurrent })), true);
    const authorized = await input.storage.transaction(tx => service.authorizeEpisode(tx,
      { ...input, nowMs: clock() }));
    assert.equal(typeof authorized, 'function');
    assert.equal(authorized(), true);
    assert.equal(await input.storage.transaction(tx => service.authorizeEpisode(tx,
      { ...input, episodeId: id(), nowMs: clock() })), null,
    'a signed reply cannot authorize another friendship episode');
    lastAuthorized.set(input.storage, { ...input, nowMs: clock() });
    return { status: 'submitted' };
  };
  const fences = { requestCurrent: requireCurrent, requestSignal: signal,
    authorizeEpisode: (tx, input) => freshness.get(input.role === 'sender'
      ? writer.storage : replica.storage).authorizeEpisode(tx, input), requestFreshness,
    readOriginal: async (tx, input) => {
      assert.equal(input.profileId, profile.profileId);
      assert.equal(input.deviceId, writer.local.deviceId);
      assert.equal(input.peerId, peerId);
      const wanted = expected.get(input.eventId);
      assert.ok(wanted, 'only indexed at-origin events can enter the batch');
      assert.equal(input.objectId, wanted.scope.objectId);
      return originals.get(writer).readLocalAuthoredSource(tx,
        { peerId, objectId: wanted.scope.objectId, eventId: input.eventId });
    },
    limits: { maxEventBytes: 2048, maxEvents: 64, maxJournalBytes: 8192 } };
  const progress = new Map([[writer, {}], [replica, {}]]);
  async function run(party, links) {
    return dispatchFriendsOwnTransfer({ api, storage: party.storage,
      sender: links.sender.capability, recipient: links.recipient.capability,
      choice: choices.get(party), openTransport: async capability =>
        capability === links.sender.capability ? links.sender.mailbox : links.recipient.mailbox,
      requireCurrent, signal, progress: progress.get(party), packetTTL: 25_000, clock,
      interactiveAuthor: fences });
  }
  if (batches) {
    async function awaitBatch(sources, approval, label) {
      const deadline = clock() + 150_000;
      let lastRun;
      for (let turn = 0; turn < 160 && requireCurrent() && clock() < deadline; turn++) {
        lastRun = [await run(writer, forward), await run(replica, reverse)];
        const checkpoint = await writer.storage.transaction(tx => readOwnInteractiveBackfillFromTransaction(tx,
          approval, peerId, episodeId));
        if (checkpoint.pending.length !== 0 || checkpoint.cursor < sources.length) continue;
        for (const item of sources) {
          const received = await replica.storage.transaction(tx => tx.readConversationInteractiveItem({
            profileId: profile.profileId, peerId, messageId: item.scope.rootMessageId,
            direction: 'outgoing', nowMs: clock() }));
          assert.equal(received?.text, item.body.definition.title, `${label}: missing exact original`);
          const marker = await writer.storage.transaction(tx => readCompletedOriginalFromTransaction(tx,
            { profileId: profile.profileId, deviceId: writer.local.deviceId,
              peerDeviceId: replica.local.deviceId, peerId, episodeId, eventId: item.body.event.id }));
          assert.equal(marker, item.eventDigest, `${label}: original lacks verified completion`);
        }
        return checkpoint;
      }
      const checkpoint = await writer.storage.transaction(tx => readOwnInteractiveBackfillFromTransaction(tx,
        approval, peerId, episodeId));
      const jobs = await writer.storage.transaction(tx => listOwnInteractiveAuthorJobsFromTransaction(tx,
        { profileId: profile.profileId, deviceId: writer.local.deviceId, nowMs: clock() }));
      const sending = await writer.storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
        { storage: writer.storage, approval, nowMs: clock() }));
      const receiving = await replica.storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
        { storage: replica.storage, approval: approvals.get(replica), nowMs: clock() }));
      assert.fail(`${label}: bounded original batch did not complete over pinned Relay: ${JSON.stringify({
        checkpoint, jobs: jobs.map(item => item.body.event.id), lastRun,
        sending: sending.map(item => [item.role, item.pairRevision, item.friendSinceMs]),
        receiving: receiving.map(item => [item.role, item.pairRevision, item.friendSinceMs]),
        authorPair: jobs.map(item => [item.pairRevision, item.friendSinceMs]),
        senderCurrent: readOwnDeviceSyncAuthority(forward.sender.capability)?.current(),
        recipientCurrent: readOwnDeviceSyncAuthority(forward.recipient.capability)?.current(),
        senderProgress: progress.get(writer), recipientProgress: progress.get(replica) })}`);
    }
    const firstSources = firstPage.sources.map(item => item.source);
    const first = await awaitBatch(firstSources, approvals.get(writer), 'first batch');
    assert.equal(first.cursor, 8);
    assert.equal(first.scannedThrough, 8);
    assert.equal(await replica.storage.transaction(tx => tx.readConversationInteractiveItem({
      profileId: profile.profileId, peerId, messageId: lastSource.scope.rootMessageId,
      direction: 'outgoing', nowMs: clock() })), null,
    'the ninth original cannot leak into an already bounded consent');
    assert.deepEqual(await queueInteractive(writer, peerId, 'sender', 'poll'),
      { status: 'renew-required', pendingEvents: 0, hasMore: false });
    for (const link of [forward.sender, forward.recipient, reverse.sender, reverse.recipient]) link.mailbox.close();
    const beforeRestart = [writer, replica].map(party => [party, lastAuthorized.get(party.storage)]);
    await restartProtected();
    for (const [party, scope] of beforeRestart) {
      const reopened = party.storage;
      const service = createLifecycleFreshness({ storage: reopened, clock });
      freshness.set(reopened, service);
      if (scope) assert.equal(await reopened.transaction(tx => service.authorizeEpisode(tx,
        { ...scope, nowMs: clock() })), null,
        'SQLCipher restart must lose positive live challenge state');
    }
    originals.set(writer, authoredFor(writer.storage));
    progress.set(writer, {});
    progress.set(replica, {});
    assert.deepEqual(await action(writer, 'approve-poll'), { status: 'waiting' });
    assert.deepEqual(await action(replica, 'approve-poll'), { status: 'approved' });
    await ready('poll');
    for (const [party, other] of [[writer, replica], [replica, writer]]) {
      const selected = await readTemporaryOwnDeviceSelection(choiceScope(party));
      assert.equal(selected.choice.status, 'active');
      assert.equal(selected.choice.approval.category, 'poll');
      const choice = selected.choice.approval;
      assert.notEqual(choice.digest, choices.get(party).digest, 'renewal requires a new exact consent');
      choices.set(party, choice);
      approvals.set(party, { profileId: profile.profileId, deviceId: party.local.deviceId,
        peerDeviceId: other.local.deviceId, category: 'poll', consentDigest: choice.digest,
        rosterHead: forward.sender.capability.context.rosterHead,
        relayId: forward.sender.capability.context.temporaryRoom.relayId,
        generationId: forward.sender.capability.context.temporaryRoom.generationId,
        expiresAtMs: choice.permissionExpiresAtMs });
    }
    forward = { sender: await openSync(writer, 'sender', 'poll'),
      recipient: await openSync(writer, 'recipient', 'poll') };
    reverse = { sender: await openSync(replica, 'sender', 'poll'),
      recipient: await openSync(replica, 'recipient', 'poll') };
    for (const link of [forward.sender, forward.recipient, reverse.sender, reverse.recipient]) {
      assert.equal(readOwnDeviceSyncAuthority(link.capability)?.current(), true,
        'renewed transport capability must remain current after SQLCipher reopen');
    }
    for (const [links, choice] of [[forward, choices.get(writer)], [reverse, choices.get(replica)]]) {
      const sender = links.sender.capability, recipient = links.recipient.capability;
      assert.equal(readOwnDeviceSyncAuthority(sender)?.category, choice.category);
      assert.equal(readOwnDeviceSyncAuthority(recipient)?.category, choice.category);
      assert.equal(sender.role, 'sender');
      assert.equal(recipient.role, 'recipient');
      assert.equal(sender.deviceId, recipient.deviceId);
      assert.equal(recipient.context.profileId, sender.context.profileId);
      assert.equal(recipient.context.rosterHead, sender.context.rosterHead);
      assert.equal(recipient.context.senderDeviceId, sender.context.recipientDeviceId);
      assert.equal(recipient.context.recipientDeviceId, sender.context.senderDeviceId);
      assert.deepEqual(recipient.context.temporaryRoom, sender.context.temporaryRoom);
    }
    assert.deepEqual(await queueInteractive(writer, peerId, 'sender', 'poll'),
      { status: 'queued', pendingEvents: 1, hasMore: false });
    assert.deepEqual(await queueInteractive(replica, peerId, 'recipient', 'poll'),
      { status: 'queued', pendingEvents: 0, hasMore: false });
    const resumed = await writer.storage.transaction(tx => listOwnInteractiveAuthorJobsFromTransaction(tx,
      { profileId: profile.profileId, deviceId: writer.local.deviceId, nowMs: clock() }));
    assert.equal(resumed.length, 1);
    assert.equal(JSON.stringify(resumed[0].approval), JSON.stringify(approvals.get(writer)),
      'the resumed original job must be bound to the newly published consent');
    assert.equal((await writer.storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
      { storage: writer.storage, approval: approvals.get(writer), nowMs: clock() }))).length, 1,
    'renewed sender transfer job must remain current');
    const second = await awaitBatch([lastSource], approvals.get(writer), 'second batch');
    assert.equal(second.cursor, 9);
    assert.equal((await writer.storage.transaction(tx => listOwnInteractiveAuthorJobsFromTransaction(tx,
      { profileId: profile.profileId, deviceId: writer.local.deviceId, nowMs: clock() }))).length, 0,
    'confirmed jobs are compacted before a later approval can replay them');
    assert.deepEqual(await queueInteractive(writer, peerId, 'sender', 'poll'),
      { status: 'renew-required', pendingEvents: 0, hasMore: false });
    console.log('PASS native nine original events cross two exact consents and SQLCipher restart without loss or replay');
    for (const link of [forward.sender, forward.recipient, reverse.sender, reverse.recipient]) link.mailbox.close();
    return;
  }
  for (let turn = 0; turn < 24 && requireCurrent(); turn++) {
    await run(writer, forward);
    await run(replica, reverse);
    const item = await replica.storage.transaction(tx => tx.readConversationInteractiveItem({
      profileId: profile.profileId, peerId, messageId: scope.rootMessageId,
      direction: 'outgoing', nowMs: clock() }));
    if (item?.text === body.definition.title) {
      await run(writer, forward);
      const accepted = await replica.storage.transaction(tx => readAcceptedOwnTransferOfferFromTransaction(tx,
        { storage: replica.storage, approval: approvals.get(replica), peerId, nowMs: clock() }));
      assert.equal(accepted?.eventId, event.id);
      assert.equal(await writer.storage.transaction(tx => readOwnInteractiveCompletionFromTransaction(tx,
        approvals.get(writer), peerId, episodeId, accepted.transferId, event.id)),
      sha(Buffer.from(JSON.stringify(job))), 'reverse completion must commit to the protected original job');
      const checkpoint = await writer.storage.transaction(tx => readOwnInteractiveBackfillFromTransaction(tx,
        approvals.get(writer), peerId, episodeId));
      assert.equal(checkpoint.pending.length, 0, 'verified reverse completion retires the exact batch');
      assert.ok(checkpoint.cursor > 0, 'confirmed progress survives restart and a renewed consent');
      assert.deepEqual(await queueInteractive(writer, peerId, 'sender', 'poll'),
        { status: 'renew-required', pendingEvents: 0, hasMore: false });
      assert.deepEqual(await replica.storage.transaction(tx => tx.readIncomingUnread({ profileId: profile.profileId, peerId })),
        { head: 0, readThrough: 0 });
      console.log('PASS native original poll author job imports through pinned Relay with signed protected freshness');
      return;
    }
  }
  assert.fail('Original poll author job did not import through pinned Relay');
}

async function exerciseTemporaryOwnDeviceHTTPS({ input, api, writer, replica, root, profile, clock }) {
  const { origin, dialOrigin, tlsFingerprint, certPem, serverId, cutoverDigest, anchorDigest, relayId, generationId, grantId, expiresAtMs } = input;
  assert.equal(new URL(dialOrigin).hostname, '127.0.0.1');
  assert.match(new URL(origin).hostname, /^10\./);
  assert.equal(input.profileId, profile.profileId);
  assert.equal(input.rosterHead, writer.rosterHead);
  assert.match(input.communityProfileId, /^[0-9a-f]{64}$/);
  assert.match(input.writerCommunityDeviceId, /^[0-9a-f]{64}$/);
  assert.match(input.replicaCommunityDeviceId, /^[0-9a-f]{64}$/);
  assert.notEqual(input.writerCommunityDeviceId, input.replicaCommunityDeviceId);
  const controller = new AbortController();
  const { signal } = controller;
  const clockLimit = Math.min(input.roster.record.expiresAtMs, expiresAtMs);
  const requireCurrent = () => !signal.aborted && clock() < clockLimit;
  async function nextPending(mailbox) {
    let cursor = null;
    for (let page = 0; page < 32 && requireCurrent(); page++) {
      const result = await mailbox.pending(cursor, { signal });
      if (result.items.length) return result.items;
      if (!result.nextCursor) return [];
      assert.notEqual(result.nextCursor, cursor, 'pending cursor must advance');
      cursor = result.nextCursor;
    }
    assert.fail('pending mailbox did not advance to a visible packet');
  }
  const community = Object.freeze({ serverId, origin, tlsFingerprint, cutoverDigest, anchorDigest });
  const membership = { findJoinedFriendsLocalRelayCommunity: async wanted => wanted === serverId && requireCurrent() ? community : null,
    withCurrentFriendsLocalRelayCommunity: (approved, work) => approved === community && requireCurrent() ? work() : null };
  // The actual Go fixture listens only on loopback. Keep the approved LAN
  // origin opaque to production storage and verify the actual fixture pin.
  const openTLS = fixtureTLS({ origin: dialOrigin, certPem }, origin, tlsFingerprint, { pinOnly: true });
  const identity = { get: () => profile };
  const partyScope = party => ({ storage: party.storage, profileId: profile.profileId, localDeviceId: party.local.deviceId, signal, requireCurrent });
  const other = party => party === writer ? replica : writer;
  const choiceScope = party => ({ ...partyScope(party), deviceId: party.local.deviceId, peerDeviceId: other(party).local.deviceId });
  const runtimes = new Map();
  const panel = new BrowserWindow({ show: false, webPreferences: {
    preload: path.resolve(__dirname, '../electron/preload.cjs'), contextIsolation: true, sandbox: true, nodeIntegration: false,
  } });
  const closers = [];
  const originals = new Map();
  try {
    const branded = await probeTemporaryRoomEnrollment({ origin, tlsFingerprint, signal, requireCurrent, openTLS });
    assert.ok(branded, 'the real pinned room advertised temporary enrollment');
    assert.deepEqual({ ...branded }, { origin, tlsFingerprint, relayId, generationId });
    const startRuntime = party => createFriendsOwnDeviceRelayRuntime({ withAccess: work => work(partyScope(party)), identity,
      devices: party.devices, rosters: party.rosters, api, clock,
      policy: { packetTTL: 25_000, preKeyTTL: 30_000 }, mayRun: requireCurrent,
      temporaryOwnDevice: { membership, openTLS } });
    for (const party of [writer, replica]) {
      const { storage, local: { deviceId }, devices, rosters } = party;
      const admissions = createLocalRelayEnrollmentAdmissions({ storage, profileId: profile.profileId, deviceId,
        community, route: branded, clock, withCurrentCommunity: work => membership.withCurrentFriendsLocalRelayCommunity(community, work) });
      assert.deepEqual(await admissions.save({ result: { origin, fingerprint: tlsFingerprint, relayId, generationId, grantId, expiresAtMs,
        profileId: profile.profileId, deviceId }, expectedRevision: 0, requireCurrent, signal }), { status: 'saved' });
      runtimes.set(party, startRuntime(party));
    }
    let active = writer;
    const decisions = [];
    registerTemporaryFriendsOwnDeviceSyncIPC({ ipcMain, identity, membership,
      listOriginals: (tx, input) => originals.get(active)?.listLocalAuthoredSourcesFromTransaction(tx, input),
      devices: { get: (...args) => active.devices.get(...args), signRelayChallenge: input => active.devices.signRelayChallenge(input),
        signRelayOwnDeviceChallenge: input => active.devices.signRelayOwnDeviceChallenge(input),
        signTemporaryOwnDeviceConsent: input => active.devices.signTemporaryOwnDeviceConsent(input) },
      rosters: { readStoredProof: input => active.rosters.readStoredProof(input), readCurrentDevice: input => active.rosters.readCurrentDevice(input),
        useCurrentDevice: (input, work) => active.rosters.useCurrentDevice(input, work) },
      authorized(event) { assert.equal(event.senderFrame, panel.webContents.mainFrame); },
      captureDocument: () => () => assert.equal(panel.isDestroyed(), false), captureForeground: () => () => assert.ok(requireCurrent()),
      withSelectionAccess: work => work(partyScope(active)),
      acquireRoom: options => acquireTemporaryRoomRoute({ ...options, openTLS }),
      createControl: options => createNativeTemporaryOwnDeviceConsentControl({ ...options, openTLS }),
      confirmChoice(selection) {
        assert.equal(selection.deviceId, other(active).local.deviceId);
        decisions.push([active.local.deviceId, selection.action]);
        return true;
      },
      confirmTransfer(selection) {
        assert.equal(selection.peerDeviceId, other(active).local.deviceId);
        assert.equal(selection.temporaryRoom.serverId, serverId);
        assert.match(selection.episodeId, /^[a-f0-9]{64}$/);
        if (selection.category === 'thumbnail') {
          assert.equal(selection.role === 'sender' ? /^[a-f0-9]{64}$/.test(selection.messageId) :
            selection.messageId === undefined, true,
          'sender selects one JPEG; recipient approves one item within the reviewed dialogue episode');
        }
        return true;
      },
      onChanged(peer) { runtimes.get(active).wake(peer); },
    });
    let seenCandidate;
    const recipientLookups = [];
    registerTemporaryFriendsRelationshipIPC({ ipcMain, identity, membership, api,
      devices: replica.devices, rosters: replica.rosters,
      authorized(event) { assert.equal(event.senderFrame, panel.webContents.mainFrame); },
      captureDocument: () => () => assert.equal(panel.isDestroyed(), false), captureForeground: () => () => assert.ok(requireCurrent()),
      withAccess: work => work(partyScope(replica)),
      async acquireRelay(options) {
        const lease = await acquireNativeTemporaryOwnDeviceRelay({ ...options, openTLS });
        recipientLookups.push({ room: Boolean(lease) });
        if (!lease) return null;
        return { ...lease, async acquireCapability(...args) {
          const capability = await lease.acquireCapability(...args);
          recipientLookups.push({ capability: Boolean(capability) });
          return capability;
        } };
      },
      sibling: { collect() { assert.fail('Declined candidate tried to confirm a route'); } },
      confirm(peerId) { seenCandidate = peerId; return false; },
    });
    await panel.loadURL('data:text/html,' + encodeURIComponent('<!doctype html><title>Temporary own-device fixture</title>'));
    const action = async (party, kind) => {
      active = party;
      const args = [serverId, other(party).local.deviceId, kind].map(value => JSON.stringify(value));
      return panel.webContents.executeJavaScript(`window.desktop.changeTemporaryFriendsOwnDeviceSync(${args.join(',')})`);
    };
    const queueInteractive = async (party, peerId, role, category) => {
      active = party;
      const args = [serverId, other(party).local.deviceId, peerId, role, category].map(JSON.stringify);
      return panel.webContents.executeJavaScript(`window.desktop.queueTemporaryFriendsOwnDeviceInteractiveTransfer(${args.join(',')})`);
    };
    assert.deepEqual(await action(writer, 'approve'), { status: 'waiting' });
    assert.equal((await readTemporaryOwnDeviceSelection(choiceScope(writer))).choice.status, 'waiting');
    assert.equal(await readTemporaryOwnDeviceSelection(choiceScope(replica)), null);
    console.log('PASS real pinned temporary Relay leaves the first protected preload approval waiting');
    assert.deepEqual(await action(replica, 'approve'), { status: 'approved' });
    let phases;
    const wait = clock() + 38_000;
    do {
      phases = [];
      for (const party of [writer, replica]) {
        const selected = await readTemporaryOwnDeviceSelection(choiceScope(party));
        phases.push([selected?.choice.status, selected && runtimes.get(party).status({ ...choiceScope(party),
          revision: selected.choice.revision, temporaryRoom: selected.temporaryRoom })]);
      }
      if (phases.every(([choice, phase]) => choice === 'active' && phase === 'ready')) break;
      await delay(100, undefined, { signal });
    } while (requireCurrent() && clock() < wait);
    assert.deepEqual(phases, [['active', 'ready'], ['active', 'ready']], 'both actual native workers must finish the room-scoped Signal bootstrap');
    console.log('PASS both exact native supervisors establish nickname Signal state through the real volatile Go Relay');

    async function openSync(party, role, category = 'nickname') {
      const selected = await readTemporaryOwnDeviceSelection(choiceScope(party));
      const scoped = { ...choiceScope(party), temporaryRoom: selected.temporaryRoom };
      const approval = await acquireTemporaryOwnDeviceApproval(scoped, { expectedRevision: selected.choice.revision, clock });
      assert.ok(approval);
      closers.push(approval.release);
      const room = await acquireNativeTemporaryOwnDeviceRelay({ ...scoped, identity, devices: party.devices, rosters: party.rosters, membership,
        serverId, expected: selected.temporaryRoom, expectedRosterHead: party.rosterHead, openTLS, clock });
      assert.ok(room);
      closers.push(room.release);
      const capability = await room.acquireCapability(role, { approval, api, signal });
      assert.ok(capability);
      assert.equal(approval.category, category);
      assert.deepEqual(capability.context.temporaryRoom, { relayId, generationId });
      const mailbox = await openOwnDeviceRelayMailbox({ capability, signal });
      closers.push(mailbox.close);
      return { mailbox, capability, room: selected.temporaryRoom, ...(category === 'nickname' && {
        sync: createDMOwnDeviceSync({ api, storage: party.storage, capability, clock }) }) };
    }
    const sender = await openSync(writer, 'sender');
    const receiver = await openSync(replica, 'recipient');
    const publication = { operationId: randomBytes(16).toString('hex'), expectedRevision: 0, nickname: 'Confirmed temporary nickname',
      expiresAtMs: Math.min(clock() + 15_000, sender.mailbox.context.expiresAtMs) };
    assert.deepEqual(await sender.sync.stageNickname(publication), { status: 'staged', revision: 1 });
    assert.deepEqual(await sender.sync.sendPending({ transport: sender.mailbox, signal }), { status: 'relay-accepted', revision: 1 });
    const listing = await receiver.mailbox.pending();
    assert.equal(listing.items.length, 1);
    assert.deepEqual(await receiver.sync.receive({ reference: listing.items[0], transport: receiver.mailbox, signal }),
      { status: 'applied', acknowledged: true });
    assert.deepEqual(await receiver.sync.readNickname(), { status: 'ready', nickname: publication.nickname, revision: 1 });
    console.log('PASS native encrypted nickname crosses real pinned temporary Go Relay with exact acknowledgement');
    sender.mailbox.close();
    receiver.mailbox.close();
    assert.deepEqual(await action(writer, 'approve-text-history'), { status: 'waiting' });
    assert.deepEqual(await action(replica, 'approve-text-history'), { status: 'approved' });
    const textWait = clock() + 38_000;
    do {
      phases = [];
      for (const party of [writer, replica]) {
        const selected = await readTemporaryOwnDeviceSelection(choiceScope(party));
        phases.push([selected?.choice.status, selected?.choice.approval?.category,
          selected && runtimes.get(party).status({ ...choiceScope(party), revision: selected.choice.revision,
            temporaryRoom: selected.temporaryRoom })]);
      }
      if (phases.every(([choice, category, phase]) => choice === 'active' && category === 'text-history' && phase === 'ready')) break;
      await delay(100, undefined, { signal });
    } while (requireCurrent() && clock() < textWait);
    assert.deepEqual(phases, [['active', 'text-history', 'ready'], ['active', 'text-history', 'ready']]);
    const textSender = await openSync(writer, 'sender', 'text-history');
    const textReceiver = await openSync(replica, 'recipient', 'text-history');
    const historyPeer = id();
    const historyMessage = id();
    const episodeId = id();
    const transferId = randomBytes(16).toString('hex');
    await writer.storage.transaction(tx => tx.saveIncoming({ senderProfileId: historyPeer, senderDeviceId: id(),
      recipientProfileId: profile.profileId, recipientDeviceId: writer.local.deviceId, envelopeId: id() },
    { messageId: historyMessage, text: 'Selected text history', digest: id(), receipt: Buffer.of(1) }));
    const historyExpiresAtMs = Math.min(clock() + 15_000, textSender.capability.context.expiresAtMs);
    const review = await captureFriendsHistoryTextReview({ storage: writer.storage, profileId: profile.profileId,
      peerId: historyPeer, expiresAtMs: historyExpiresAtMs, requireCurrent, clock });
    assert.equal(review.status, 'ready');
    const encryptedOffer = { category: 'text-history', peerId: historyPeer, episodeId, transferId,
      snapshotDigest: review.review.snapshotDigest, rowCount: review.review.rowCount };
    let offered = null;
    let offerFresh = true;
    const offerFences = new WeakMap();
    const offerSender = createDMOwnDeviceSync({ api, storage: writer.storage, capability: textSender.capability, clock,
      offer: { requireCurrent, capture: async tx => {
        offerFences.set(tx, () => offerFresh);
        return encryptedOffer;
      }, check: tx => offerFences.get(tx)?.() === true } });
    const offerReceiver = createDMOwnDeviceSync({ api, storage: replica.storage, capability: textReceiver.capability, clock,
      offer: { requireCurrent, apply: async (_tx, value, deadline) => {
        assert.deepEqual(value, encryptedOffer);
        assert.equal(deadline, historyExpiresAtMs);
        offered = value;
        return 'applied';
      } } });
    assert.deepEqual(await offerSender.stageOffer({ operationId: randomBytes(16).toString('hex'), expectedRevision: 0,
      expiresAtMs: historyExpiresAtMs }),
      { status: 'staged', revision: 1 });
    offerFresh = false;
    assert.equal((await offerSender.sendPending({ transport: textSender.mailbox, signal })).status, 'unavailable',
      'a protected offer cannot leave after its author proof is lost');
    assert.equal((await textReceiver.mailbox.pending()).items.length, 0);
    offerFresh = true;
    assert.deepEqual(await offerSender.sendPending({ transport: textSender.mailbox, signal }),
      { status: 'relay-accepted', revision: 1 });
    const offeredPending = (await textReceiver.mailbox.pending()).items;
    assert.equal(offeredPending.length, 1);
    assert.deepEqual(await offerReceiver.receive({ reference: offeredPending[0], transport: textReceiver.mailbox, signal }),
      { status: 'applied', acknowledged: true });
    assert.deepEqual(offered, encryptedOffer);
    let historyAuthorized = true;
    const historyOptions = { peerId: historyPeer, episodeId, transferId, requireCurrent: scope =>
      historyAuthorized && requireCurrent() && scope.episodeId === episodeId && scope.peerId === historyPeer };
    const historySender = createDMOwnDeviceSync({ api, storage: writer.storage, capability: textSender.capability,
      history: { ...historyOptions, reviewedText: { ...review.review, selectedKeys: review.selectedKeys } }, clock });
    const historyReceiver = createDMOwnDeviceSync({ api, storage: replica.storage, capability: textReceiver.capability,
      history: { ...historyOptions, reviewedText: review.review }, clock });
    assert.throws(() => createDMOwnDeviceSync({ api, storage: writer.storage, capability: textSender.capability,
      history: { ...historyOptions, episodeId: undefined, reviewedText: { ...review.review, selectedKeys: review.selectedKeys } }, clock }));
    const textPublication = { operationId: randomBytes(16).toString('hex'), expectedRevision: 0, expiresAtMs: historyExpiresAtMs };
    assert.deepEqual(await historySender.stageHistoryText(textPublication), { status: 'staged', revision: 1 });
    assert.deepEqual(await historySender.sendPending({ transport: textSender.mailbox, signal }),
      { status: 'relay-accepted', revision: 1 });
    const historyPending = (await textReceiver.mailbox.pending()).items;
    assert.equal(historyPending.length, 1);
    assert.deepEqual(await historyReceiver.receive({ reference: historyPending[0], transport: textReceiver.mailbox, signal }),
      { status: 'applied', acknowledged: true });
    assert.deepEqual(await historyReceiver.receive({ reference: historyPending[0], transport: textReceiver.mailbox, signal }),
      { status: 'duplicate', acknowledged: true });
    const imported = await replica.storage.transaction(tx => tx.readConversationTimeline({ profileId: profile.profileId,
      peerId: historyPeer, nowMs: clock(), limit: 25, localOnly: true }));
    assert.deepEqual(imported.items.map(row => [row.messageId, row.historyImported, row.sequence]),
      [[historyMessage, true, null]]);
    historyAuthorized = false;
    assert.deepEqual(await historySender.sendPending({ transport: textSender.mailbox, signal }), { status: 'unavailable' });
    textSender.mailbox.close();
    textReceiver.mailbox.close();
    console.log('PASS native text category crosses pinned Go Relay with exact episode and no new delivery sequence');
    const stockRoot = { deviceKey: generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x };
    const stockPeerId = friendsProfileIdForRoot(stockRoot.deviceKey);
    const stockAt = clock();
    const stockPair = { localProfileId: profile.profileId, peerProfileId: stockPeerId, revision: 1,
      blocked: false, closedThroughMs: 0, friendSinceMs: stockAt - 1000, changedAtMs: stockAt - 1000,
      requests: [{ requestId: id(), requestDigest: id(), senderProfileId: profile.profileId,
        recipientProfileId: stockPeerId, issuedAtMs: stockAt - 1500, expiresAtMs: stockAt + 20_000,
        status: 'accepted' }] };
    for (const party of [writer, replica]) {
      assert.equal(await new FriendsPairStore({ storage: party.storage, localProfileId: profile.profileId })
        .compareAndSetPair(profile.profileId, stockPeerId, null,
          { peerRoot: stockRoot.deviceKey, peerTrust: 'tofu', pair: stockPair }), true);
    }
    const stockMessage = id();
    await writer.storage.transaction(tx => tx.saveIncoming({ senderProfileId: stockPeerId, senderDeviceId: id(),
      recipientProfileId: profile.profileId, recipientDeviceId: writer.local.deviceId, envelopeId: id() },
    { messageId: stockMessage, text: 'Stock reviewed dialogue', digest: id(), receipt: Buffer.of(1) }));
    const queueStock = async (party, role) => {
      active = party;
      const args = [serverId, other(party).local.deviceId, stockPeerId, role].map(value => JSON.stringify(value));
      return panel.webContents.executeJavaScript(`window.desktop.queueTemporaryFriendsOwnDeviceTextTransfer(${args.join(',')})`);
    };
    assert.deepEqual(await queueStock(replica, 'recipient'), { status: 'queued' });
    assert.deepEqual(await queueStock(writer, 'sender'), { status: 'queued' });
    const stockDeadline = clock() + 18_000;
    let stockImported = false;
    do {
      const page = await replica.storage.transaction(tx => tx.readConversationTimeline({ profileId: profile.profileId,
        peerId: stockPeerId, nowMs: clock(), limit: 25, localOnly: true }));
      stockImported = (page?.items ?? []).some(row => row.messageId === stockMessage && row.historyImported === true);
      if (stockImported) break;
      await delay(100, undefined, { signal });
    } while (requireCurrent() && clock() < stockDeadline);
    if (!stockImported) {
      async function approvalFor(party) {
        const selected = await readTemporaryOwnDeviceSelection(choiceScope(party));
        return { profileId: profile.profileId, deviceId: party.local.deviceId,
          peerDeviceId: other(party).local.deviceId, category: 'text-history',
          consentDigest: selected.choice.digest, rosterHead: selected.choice.approval.rosterHead,
          relayId, generationId, expiresAtMs: selected.choice.approval.permissionExpiresAtMs };
      }
      const senderApproval = await approvalFor(writer);
      const recipientApproval = await approvalFor(replica);
      const senderJobs = await writer.storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
        { storage: writer.storage, approval: senderApproval, nowMs: clock() }));
      const recipientJobs = await replica.storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
        { storage: replica.storage, approval: recipientApproval, nowMs: clock() }));
      const accepted = await replica.storage.transaction(tx => readAcceptedOwnTransferOfferFromTransaction(tx,
        { storage: replica.storage, approval: recipientApproval, peerId: stockPeerId, nowMs: clock() }));
      const stockProgress = senderJobs[0] && await createDMOwnDeviceSync({ api, storage: writer.storage,
        capability: textSender.capability, clock, history: { peerId: stockPeerId,
          episodeId: senderJobs[0].episodeId, transferId: senderJobs[0].operationId,
          reviewedText: { ...senderJobs[0].reviewedText,
            expiresAtMs: Math.min(senderJobs[0].expiresAtMs, textSender.capability.context.expiresAtMs) },
          requireCurrent } }).readHistoryProgress();
      console.log('STOCK_DIAGNOSTIC', JSON.stringify({ senderJobs: senderJobs.length, recipientJobs: recipientJobs.length,
        accepted: Boolean(accepted), stockProgress, senderCapabilityMs: textSender.capability.context.expiresAtMs - clock(),
        senderJobMs: senderJobs[0]?.expiresAtMs - clock() }));
    }
    assert.equal(stockImported, true, 'stock protected jobs must move the reviewed text without a manual engine');
    console.log('PASS stock scoped text job and reviewed offer import through both native workers');
    const gapSend = await openSync(writer, 'sender', 'text-history');
    const gapReceive = await openSync(replica, 'recipient', 'text-history');
    let gapValue = { category: 'text-history', peerId: id(), episodeId: id(),
      transferId: randomBytes(16).toString('hex'), snapshotDigest: id(), rowCount: 1 };
    const gapSender = createDMOwnDeviceSync({ api, storage: writer.storage, capability: gapSend.capability, clock,
      offer: { requireCurrent, capture: async () => gapValue } });
    const gapReceiver = createDMOwnDeviceSync({ api, storage: replica.storage, capability: gapReceive.capability, clock,
      offer: { requireCurrent, apply: async () => 'applied' } });
    async function sendGapOffer() {
      const progress = await gapSender.readOfferProgress();
      assert.equal(progress.status, 'progress');
      const request = { operationId: randomBytes(16).toString('hex'), expectedRevision: progress.revision,
        expiresAtMs: Math.min(clock() + 10_000, gapSend.capability.context.expiresAtMs) };
      assert.deepEqual(await gapSender.stageOffer(request), { status: 'staged', revision: progress.revision + 1 });
      assert.deepEqual(await gapSender.sendPending({ transport: gapSend.mailbox, signal }),
        { status: 'relay-accepted', revision: progress.revision + 1 });
    }
    await sendGapOffer();
    const firstGap = (await gapReceive.mailbox.pending()).items;
    assert.equal(firstGap.length, 1);
    gapValue = { ...gapValue, transferId: randomBytes(16).toString('hex'), snapshotDigest: id() };
    await sendGapOffer();
    const gapPending = (await gapReceive.mailbox.pending()).items;
    assert.equal(gapPending.length, 2);
    const newerGap = gapPending.find(item => item.address.envelopeId !== firstGap[0].address.envelopeId);
    assert.ok(newerGap);
    assert.deepEqual(await gapReceiver.receive({ reference: newerGap, transport: gapReceive.mailbox, signal }),
      { status: 'retry' }, 'a missing encrypted offer revision cannot jump the recipient head');
    assert.deepEqual(await gapReceiver.receive({ reference: firstGap[0], transport: gapReceive.mailbox, signal }),
      { status: 'applied', acknowledged: true });
    assert.deepEqual(await gapReceiver.receive({ reference: newerGap, transport: gapReceive.mailbox, signal }),
      { status: 'applied', acknowledged: true });
    gapSend.mailbox.close();
    gapReceive.mailbox.close();
    console.log('PASS authenticated offer revisions reject a gap and converge in order');
    assert.deepEqual(await action(writer, 'approve-thumbnail'), { status: 'waiting' });
    assert.deepEqual(await action(replica, 'approve-thumbnail'), { status: 'approved' });
    const previewWait = clock() + 38_000;
    do {
      phases = [];
      for (const party of [writer, replica]) {
        const selected = await readTemporaryOwnDeviceSelection(choiceScope(party));
        phases.push([selected?.choice.status, selected?.choice.approval?.category,
          selected && runtimes.get(party).status({ ...choiceScope(party), revision: selected.choice.revision,
            temporaryRoom: selected.temporaryRoom })]);
      }
      if (phases.every(([choice, category, phase]) => choice === 'active' && category === 'thumbnail' && phase === 'ready')) break;
      await delay(100, undefined, { signal });
    } while (requireCurrent() && clock() < previewWait);
    assert.deepEqual(phases, [['active', 'thumbnail', 'ready'], ['active', 'thumbnail', 'ready']]);
    const previewSender = await openSync(writer, 'sender', 'thumbnail');
    const previewReceiver = await openSync(replica, 'recipient', 'thumbnail');
    const { jpeg } = await import('./fixtures/dm-attachment-preview.mjs');
    const previewRoot = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
    const previewPeer = friendsProfileIdForRoot(previewRoot);
    const previewMessageId = id();
    const previewAddress = { senderProfileId: previewPeer, senderDeviceId: id(),
      recipientProfileId: profile.profileId, recipientDeviceId: writer.local.deviceId, envelopeId: id() };
    const previewContext = { fileId: id(), messageId: previewMessageId, originProfileId: previewPeer,
      originDeviceId: previewAddress.senderDeviceId, originAuthorization: id(), peerProfileId: profile.profileId,
      plaintextBytes: jpeg.length, kind: 'image', mediaType: 'image/jpeg', originalName: 'preview.jpg' };
    const previewSourceFile = path.join(directory, 'preview-source.jpg');
    const previewSealedFile = path.join(directory, 'preview-sealed.bin');
    await writeFile(previewSourceFile, jpeg);
    const previewInput = await open(previewSourceFile, 'r');
    const previewOutput = await open(previewSealedFile, 'wx');
    let previewManifest;
    try {
      const sealed = await sealFriendsFile(previewInput, previewOutput,
        { plaintextBytes: jpeg.length, aad: friendsFileAAD(previewContext) });
      previewManifest = buildFriendsFileManifest(previewContext, sealed);
      sealed.key.fill(0);
    } finally { await previewOutput.close(); await previewInput.close(); }
    const previewReference = { relayId: id(), generationId: id(), objectId: id(),
      routeRevision: 7, expiresAtMs: clock() + 30_000 };
    const previewRecipientAuthorization = id();
    const previewOriginal = encodeDMFileEnvelope(previewAddress, previewManifest,
      { recipientAuthorization: previewRecipientAuthorization, reference: previewReference });
    const previewEnvelope = encodeDMFilePreviewEnvelope(previewAddress, previewOriginal,
      { originAuthorization: previewContext.originAuthorization,
        recipientAuthorization: previewRecipientAuthorization, reference: previewReference }, jpeg);
    const previewRecord = Buffer.from(JSON.stringify({ version: 2, packetDigest: sha(previewEnvelope),
      envelope: previewEnvelope.toString('base64url'), receipt: null }));
    await writer.storage.transaction(async tx => {
      await tx.reserveIncomingFile(previewAddress, { messageId: previewMessageId,
        manifestDigest: dmFileManifestDigest(previewManifest), record: previewRecord });
      await tx.publishIncomingFileHistory(previewAddress, { messageId: previewMessageId,
        manifestDigest: dmFileManifestDigest(previewManifest), metadata: projectFileManifest(previewManifest) });
    });
    const previewAt = clock();
    const previewPair = { localProfileId: profile.profileId, peerProfileId: previewPeer, revision: 1,
      blocked: false, closedThroughMs: 0, friendSinceMs: previewAt - 1000, changedAtMs: previewAt - 1000,
      requests: [{ requestId: id(), requestDigest: id(), senderProfileId: profile.profileId,
        recipientProfileId: previewPeer, issuedAtMs: previewAt - 1500, expiresAtMs: previewAt + 120_000,
        status: 'accepted' }] };
    for (const party of [writer, replica]) {
      assert.equal(await new FriendsPairStore({ storage: party.storage, localProfileId: profile.profileId })
        .compareAndSetPair(profile.profileId, previewPeer, null,
          { peerRoot: previewRoot, peerTrust: 'tofu', pair: previewPair }), true);
    }
    async function checkStockPreviewSource(party) {
      active = party;
      const args = [serverId, other(party).local.deviceId, previewPeer, previewMessageId];
      return panel.webContents.executeJavaScript(
        `window.desktop.checkTemporaryFriendsOwnDeviceThumbnailSource(${args.map(JSON.stringify).join(',')})`);
    }
    assert.deepEqual(await checkStockPreviewSource(writer), { status: 'ready' },
      'only the exact authenticated addressed v5 locator is selectable');
    assert.deepEqual(await checkStockPreviewSource(replica), { status: 'none' });
    async function queueStockPreview(party, role, messageId) {
      active = party;
      const args = [serverId, other(party).local.deviceId, previewPeer, role, messageId];
      return panel.webContents.executeJavaScript(`window.desktop.queueTemporaryFriendsOwnDeviceThumbnailTransfer(${args.map(JSON.stringify).join(',')})`);
    }
    assert.deepEqual(await queueStockPreview(replica, 'recipient', null), { status: 'queued' });
    assert.deepEqual(await queueStockPreview(writer, 'sender', previewMessageId), { status: 'queued' });
    let stockPreview;
    const stockPreviewDeadline = clock() + 30_000;
    do {
      stockPreview = await replica.storage.transaction(tx => tx.readImportedFriendsHistoryPreview(
        { profileId: profile.profileId, peerId: previewPeer, messageId: previewMessageId, direction: 'incoming' }));
      if (stockPreview) break;
      await delay(100, undefined, { signal });
    } while (requireCurrent() && clock() < stockPreviewDeadline);
    if (!stockPreview) {
      const approvalFor = async party => {
        const selected = await readTemporaryOwnDeviceSelection(choiceScope(party));
        return { profileId: profile.profileId, deviceId: party.local.deviceId,
          peerDeviceId: other(party).local.deviceId, category: 'thumbnail', consentDigest: selected.choice.digest,
          rosterHead: selected.choice.approval.rosterHead, relayId, generationId,
          expiresAtMs: selected.choice.approval.permissionExpiresAtMs };
      };
      const senderApproval = await approvalFor(writer);
      const recipientApproval = await approvalFor(replica);
      const senderJobs = await writer.storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
        { storage: writer.storage, approval: senderApproval, nowMs: clock() }));
      const recipientJobs = await replica.storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
        { storage: replica.storage, approval: recipientApproval, nowMs: clock() }));
      const accepted = await replica.storage.transaction(tx => readAcceptedOwnTransferOfferFromTransaction(tx,
        { storage: replica.storage, approval: recipientApproval, peerId: previewPeer, nowMs: clock() }));
      console.log('PREVIEW_STOCK_DIAGNOSTIC', JSON.stringify({ senderJobs: senderJobs.length,
        recipientJobs: recipientJobs.length, accepted: Boolean(accepted), senderRemainingMs: senderApproval.expiresAtMs - clock() }));
    }
    assert.equal(stockPreview?.preview.digest, sha(jpeg), 'stock thumbnail job must import the addressed JPEG');
    assert.equal(await replica.storage.transaction(tx => tx.readImportedFriendsHistoryAttachment(
      { profileId: profile.profileId, peerId: previewPeer, messageId: previewMessageId, direction: 'incoming' })), null);
    const stockPreviewTimeline = await replica.storage.transaction(tx => tx.readConversationTimeline({ profileId: profile.profileId,
      peerId: previewPeer, nowMs: clock(), limit: 25, localOnly: true }));
    assert.equal(stockPreviewTimeline.items.find(row => row.messageId === previewMessageId)?.sequence, null);
    assert.deepEqual(await checkStockPreviewSource(replica), { status: 'none' },
      'an imported thumbnail is not a new transferable source');
    console.log('PASS stock thumbnail job crosses pinned Go Relay without original bytes or new delivery sequence');
    const previewEpisode = acceptedFriendsEpisode(previewPair, profile.profileId, previewPeer);
    const previewTransferId = randomBytes(16).toString('hex');
    const previewOptions = { peerId: previewPeer, episodeId: previewEpisode, transferId: previewTransferId,
      messageId: previewMessageId, requireCurrent: scope => requireCurrent() &&
        scope.peerId === previewPeer && scope.episodeId === previewEpisode };
    assert.throws(() => createDMOwnDeviceSync({ api, storage: writer.storage,
      capability: textSender.capability, preview: previewOptions, clock }),
    /Invalid protected own-device sync record/);
    const ownPreviewSender = createDMOwnDeviceSync({ api, storage: writer.storage,
      capability: previewSender.capability, preview: previewOptions, clock });
    const ownPreviewReceiver = createDMOwnDeviceSync({ api, storage: replica.storage,
      capability: previewReceiver.capability, preview: previewOptions, clock });
    const ownPreviewExpiry = Math.min(clock() + 25_000, previewSender.capability.context.expiresAtMs);
    let completedReference;
    for (let revision = 0; revision < 32; revision++) {
      const request = { operationId: randomBytes(16).toString('hex'),
        expectedRevision: revision, expiresAtMs: ownPreviewExpiry };
      const staged = await ownPreviewSender.stageThumbnail(request);
      assert.deepEqual(staged, { status: 'staged', revision: revision + 1 });
      assert.deepEqual(await ownPreviewSender.stageThumbnail(request), { status: 'already-staged', revision: revision + 1 },
        'same page retry must retain its exact staged ciphertext');
      assert.deepEqual(await ownPreviewSender.sendPending({ transport: previewSender.mailbox, signal }),
        { status: 'relay-accepted', revision: revision + 1 });
      const pending = (await previewReceiver.mailbox.pending()).items;
      assert.equal(pending.length, 1);
      const received = await ownPreviewReceiver.receive({ reference: pending[0], transport: previewReceiver.mailbox, signal });
      assert.equal(received.acknowledged, true);
      if (received.status === 'applied') { completedReference = pending[0]; break; }
      assert.equal(received.status, 'page-staged');
      if (revision === 31) assert.fail('preview exceeded page budget');
    }
    const importedPreview = await replica.storage.transaction(tx => tx.readImportedFriendsHistoryPreview(
      { profileId: profile.profileId, peerId: previewPeer, messageId: previewMessageId, direction: 'incoming' }));
    assert.equal(importedPreview?.preview.digest, sha(jpeg));
    assert.deepEqual(await ownPreviewReceiver.receive({ reference: completedReference,
      transport: previewReceiver.mailbox, signal }), { status: 'duplicate', acknowledged: true });
    assert.equal(await replica.storage.transaction(tx => tx.readImportedFriendsHistoryAttachment(
      { profileId: profile.profileId, peerId: previewPeer, messageId: previewMessageId, direction: 'incoming' })), null);
    await replica.storage.close();
    replica.storage = replica.open('open');
    assert.equal((await replica.storage.transaction(tx => tx.readImportedFriendsHistoryPreview(
      { profileId: profile.profileId, peerId: previewPeer, messageId: previewMessageId, direction: 'incoming' })))?.preview.digest,
    sha(jpeg));
    previewSender.mailbox.close();
    previewReceiver.mailbox.close();
    await writer.storage.transaction(tx => tx.removeIncomingHistory({ profileId: profile.profileId,
      peerId: previewPeer, messageId: previewMessageId }));
    assert.deepEqual(await checkStockPreviewSource(writer), { status: 'none' },
      'deleting the original addressed source retires its selectable thumbnail');
    console.log('PASS native preview category transfers JPEG without downloading the original');
    assert.deepEqual(await action(writer, 'approve-friendship'), { status: 'waiting' });
    assert.deepEqual(await action(replica, 'approve-friendship'), { status: 'approved' });
    const friendshipWait = clock() + 38_000;
    do {
      phases = [];
      for (const party of [writer, replica]) {
        const selected = await readTemporaryOwnDeviceSelection(choiceScope(party));
        phases.push([selected?.choice.status, selected?.choice.approval?.category,
          selected && runtimes.get(party).status({ ...choiceScope(party), revision: selected.choice.revision,
            temporaryRoom: selected.temporaryRoom })]);
      }
      if (phases.every(([choice, category, phase]) => choice === 'active' && category === 'friendship' && phase === 'ready')) break;
      await delay(100, undefined, { signal });
    } while (requireCurrent() && clock() < friendshipWait);
    assert.deepEqual(phases, [['active', 'friendship', 'ready'], ['active', 'friendship', 'ready']]);
    for (const runtime of runtimes.values()) await runtime.stop();
    const friendSender = await openSync(writer, 'sender', 'friendship');
    const friendReceiver = await openSync(replica, 'recipient', 'friendship');
    for (const crossed of [false, true]) {
      await exerciseTemporaryRelationship({ api, writer, replica, root, profile, clock, sender: friendSender.capability, receiver: friendReceiver.capability,
        send: friendSender.mailbox, receive: friendReceiver.mailbox, pending: async () => (await friendReceiver.mailbox.pending()).items, crossed,
        pinnedClosure: process.env.PAWTALK_QUALIFY_EAR08_OWN_CLOSURE === '1', room: friendSender.room,
        review: crossed ? undefined : async peerId => {
          const call = (name, ...args) => panel.webContents.executeJavaScript(`window.desktop.${name}(${args.map(arg => JSON.stringify(arg)).join(',')})`);
          const sourceDeviceId = writer.local.deviceId;
          assert.deepEqual(await call('listTemporaryFriendsRelationships', serverId), { status: 'ready', contacts: [{ peerId, sourceDeviceId }] },
            `Protected recipient lookups: ${JSON.stringify(recipientLookups)}`);
          assert.deepEqual(await call('approveTemporaryFriendsRelationship', serverId, replica.local.deviceId, peerId), { status: 'unavailable' });
          assert.equal(seenCandidate, undefined);
          assert.deepEqual(await call('approveTemporaryFriendsRelationship', serverId, sourceDeviceId, peerId), { status: 'cancelled' });
          assert.equal(seenCandidate, peerId);
        } });
    }
    console.log('PASS native signed relationship evidence is staged over the real pinned Relay, and blocked proof is withheld');
    let pollRevokeProbe;
    if (process.env.PAWTALK_QUALIFY_OWN_INTERACTIVE_COMPLETION === '1' ||
        process.env.PAWTALK_QUALIFY_OWN_INTERACTIVE_AUTHOR === '1' ||
        process.env.PAWTALK_QUALIFY_OWN_INTERACTIVE_BATCHES === '1') {
      assert.deepEqual(await action(writer, 'approve-poll'), { status: 'waiting' });
      assert.deepEqual(await action(replica, 'approve-poll'), { status: 'approved' });
      const pollWait = clock() + 38_000;
      do {
        phases = [];
        for (const party of [writer, replica]) {
          const selected = await readTemporaryOwnDeviceSelection(choiceScope(party));
          phases.push([selected?.choice.status, selected?.choice.approval?.category,
            selected && runtimes.get(party).status({ ...choiceScope(party), revision: selected.choice.revision,
              temporaryRoom: selected.temporaryRoom })]);
        }
        if (phases.every(([choice, category, phase]) => choice === 'active' && category === 'poll' && phase === 'ready')) break;
        await delay(100, undefined, { signal });
      } while (requireCurrent() && clock() < pollWait);
      assert.deepEqual(phases, [['active', 'poll', 'ready'], ['active', 'poll', 'ready']]);
      const eventSender = await openSync(writer, 'sender', 'poll');
      const eventReceiver = await openSync(replica, 'recipient', 'poll');
      const eventScope = { peerId: id(), episodeId: id(), transferId: randomBytes(16).toString('hex'), eventId: id() };
      const originalEvent = { version: 1, eventId: eventScope.eventId, text: 'Original author event '.repeat(170) };
      const eventBytes = Buffer.from(JSON.stringify(originalEvent));
      const expectedDigest = sha(eventBytes);
      const currentEvent = () => requireCurrent();
      const eventSend = createDMOwnDeviceSync({ api, storage: writer.storage, capability: eventSender.capability, clock,
        interactive: { ...eventScope, requireCurrent: currentEvent, authorizeInTransaction: async () => true,
          check: currentEvent, capture: async () => originalEvent } });
      const eventReceive = createDMOwnDeviceSync({ api, storage: replica.storage, capability: eventReceiver.capability, clock,
        interactive: { ...eventScope, requireCurrent: currentEvent, authorizeInTransaction: async () => true,
          check: currentEvent, apply: async (tx, received) => {
            assert.deepEqual(received, originalEvent);
            const old = await tx.getState('test-own-interactive-page', eventScope.eventId);
            if (old !== null) {
              try { assert.equal(sha(old), expectedDigest); return 'duplicate'; }
              finally { old.fill(0); }
            }
            await tx.insertState('test-own-interactive-page', eventScope.eventId, eventBytes);
            return 'applied';
          } } });
      const eventDeadline = Math.min(clock() + 15_000, eventSender.capability.context.expiresAtMs);
      let eventPages = 0;
      let finalReference;
      for (;;) {
        const progress = await eventSend.readHistoryProgress();
        assert.equal(progress.status, 'progress');
        if (progress.complete) break;
        assert.ok(eventPages < 16, 'bounded original event page count');
        assert.deepEqual(await eventSend.stageInteractive({ operationId: randomBytes(16).toString('hex'),
          expectedRevision: eventPages, expiresAtMs: eventDeadline }),
          { status: 'staged', revision: eventPages + 1 });
        assert.deepEqual(await eventSend.sendPending({ transport: eventSender.mailbox, signal }),
          { status: 'relay-accepted', revision: eventPages + 1 });
        const pending = await nextPending(eventReceiver.mailbox);
        assert.equal(pending.length, 1);
        if (eventPages === 0) {
          const wrongEpisode = createDMOwnDeviceSync({ api, storage: replica.storage,
            capability: eventReceiver.capability, clock, interactive: { ...eventScope, episodeId: id(),
              requireCurrent: currentEvent, authorizeInTransaction: async () => true,
              check: currentEvent, apply: async () => { throw new Error('Foreign episode cannot apply'); } } });
          assert.deepEqual(await wrongEpisode.receive({ reference: pending[0], transport: eventReceiver.mailbox, signal }),
            { status: 'retry' }, 'foreign episode cannot consume an original event page');
        }
        const delivered = await eventReceive.receive({ reference: pending[0], transport: eventReceiver.mailbox, signal });
        assert.equal(delivered.acknowledged, true);
        assert.ok(['page-staged', 'applied'].includes(delivered.status));
        finalReference = pending[0];
        eventPages++;
      }
      assert.ok(eventPages > 1, 'original event actually traverses multiple Signal pages');
      assert.deepEqual(await eventReceive.receive({ reference: finalReference, transport: eventReceiver.mailbox, signal }),
        { status: 'duplicate', acknowledged: true });
      const importedEvent = await replica.storage.transaction(tx => tx.getState('test-own-interactive-page', eventScope.eventId));
      try { assert.equal(sha(importedEvent), expectedDigest); }
      finally { importedEvent.fill(0); }
      assert.deepEqual(await replica.storage.transaction(tx => eventReceive.readCompletedInteractiveInTransaction(tx)),
        { ...eventScope, snapshotDigest: expectedDigest });
      eventBytes.fill(0);
      console.log('PASS native multi-page original event crosses pinned HTTPS with exact episode and replay rejection (synthetic author)');
      const ackSender = await openSync(replica, 'sender', 'poll');
      const ackReceiver = await openSync(writer, 'recipient', 'poll');
      const completed = { peerId: id(), episodeId: id(), transferId: randomBytes(16).toString('hex'),
        eventId: id(), snapshotDigest: id() };
      const live = () => requireCurrent();
      const outgoing = createDMOwnDeviceSync({ api, storage: replica.storage, capability: ackSender.capability, clock,
        interactiveCompletion: { ...completed, requireCurrent: live, authorizeInTransaction: async () => true,
          check: live, capture: async () => ({ snapshotDigest: completed.snapshotDigest }) } });
      const incoming = createDMOwnDeviceSync({ api, storage: writer.storage, capability: ackReceiver.capability, clock,
        interactiveCompletion: { ...completed, requireCurrent: live, authorizeInTransaction: async () => true,
          check: live, apply: async tx => {
            const raw = await tx.getState('test-own-interactive-ack', completed.transferId);
            if (raw !== null) { raw.fill(0); return 'duplicate'; }
            await tx.insertState('test-own-interactive-ack', completed.transferId, Buffer.from(completed.snapshotDigest));
            return 'applied';
          } } });
      const ackDeadline = Math.min(clock() + 15_000, ackSender.capability.context.expiresAtMs);
      assert.deepEqual(await outgoing.stageCompletion({ operationId: randomBytes(16).toString('hex'),
        expectedRevision: 0, expiresAtMs: ackDeadline }), { status: 'staged', revision: 1 });
      assert.deepEqual(await outgoing.sendPending({ transport: ackSender.mailbox, signal }),
        { status: 'relay-accepted', revision: 1 });
      const ackPacket = await nextPending(ackReceiver.mailbox);
      assert.equal(ackPacket.length, 1);
      const wrongEpisode = createDMOwnDeviceSync({ api, storage: writer.storage,
        capability: ackReceiver.capability, clock, interactiveCompletion: { ...completed,
          episodeId: id(), requireCurrent: live, authorizeInTransaction: async () => true,
          check: live, apply: async () => { throw new Error('Foreign episode cannot apply'); } } });
      assert.deepEqual(await wrongEpisode.receive({ reference: ackPacket[0], transport: ackReceiver.mailbox, signal }),
        { status: 'retry' }, 'foreign episode rolls back the Signal decrypt and leaves the packet available');
      assert.deepEqual(await incoming.receive({ reference: ackPacket[0], transport: ackReceiver.mailbox, signal }),
        { status: 'applied', acknowledged: true });
      assert.equal((await writer.storage.transaction(tx => tx.getState('test-own-interactive-ack',
        completed.transferId))).toString(), completed.snapshotDigest);
      assert.deepEqual(await incoming.receive({ reference: ackPacket[0], transport: ackReceiver.mailbox, signal }),
        { status: 'duplicate', acknowledged: true });
      console.log('PASS native reverse interactive completion packet over pinned HTTPS (transport-only synthetic freshness)');
      if (process.env.PAWTALK_QUALIFY_OWN_INTERACTIVE_AUTHOR === '1' ||
          process.env.PAWTALK_QUALIFY_OWN_INTERACTIVE_BATCHES === '1') {
        const restartProtected = async () => {
          for (const party of [writer, replica]) await runtimes.get(party).stop();
          for (const party of [writer, replica]) {
            await party.storage.close();
            party.storage = party.open('open');
            runtimes.set(party, startRuntime(party));
          }
        };
        const ready = async category => {
          const deadline = clock() + 38_000;
          do {
            const states = [];
            for (const party of [writer, replica]) {
              const selected = await readTemporaryOwnDeviceSelection(choiceScope(party));
              states.push([selected?.choice.status, selected?.choice.approval?.category,
                selected && runtimes.get(party).status({ ...choiceScope(party), revision: selected.choice.revision,
                  temporaryRoom: selected.temporaryRoom })]);
            }
            if (states.every(([choice, currentCategory, phase]) =>
              choice === 'active' && currentCategory === category && phase === 'ready')) return;
            await delay(100, undefined, { signal });
          } while (requireCurrent() && clock() < deadline);
          assert.fail(`Renewed ${category} consent did not establish both native workers`);
        };
        await exerciseLiveOriginalAuthor({ api, writer, replica, root, profile, clock, signal, choiceScope,
          forward: { sender: eventSender, recipient: ackReceiver },
          reverse: { sender: ackSender, recipient: eventReceiver }, requireCurrent, queueInteractive, originals,
          action, openSync, restartProtected, ready });
      }
      eventSender.mailbox.close();
      eventReceiver.mailbox.close();
      ackSender.mailbox.close();
      ackReceiver.mailbox.close();
      pollRevokeProbe = await openSync(replica, 'recipient', 'poll');
    }
    assert.deepEqual(await action(writer, 'revoke'), { status: 'closed' });
    assert.equal(readOwnDeviceSyncAuthority(friendSender.capability).current(), false);
    await assert.rejects((pollRevokeProbe ?? friendReceiver).mailbox.pending(), { code: 'DM_RELAY_MAILBOX_DENIED' });
    assert.deepEqual(decisions, [[writer.local.deviceId, 'approve'], [replica.local.deviceId, 'approve'],
      [writer.local.deviceId, 'approve-text-history'], [replica.local.deviceId, 'approve-text-history'],
      [writer.local.deviceId, 'approve-thumbnail'], [replica.local.deviceId, 'approve-thumbnail'],
      [writer.local.deviceId, 'approve-friendship'], [replica.local.deviceId, 'approve-friendship'],
      ...(process.env.PAWTALK_QUALIFY_OWN_INTERACTIVE_COMPLETION === '1' ||
        process.env.PAWTALK_QUALIFY_OWN_INTERACTIVE_AUTHOR === '1' ||
        process.env.PAWTALK_QUALIFY_OWN_INTERACTIVE_BATCHES === '1'
        ? [[writer.local.deviceId, 'approve-poll'], [replica.local.deviceId, 'approve-poll']] : []),
      ...(process.env.PAWTALK_QUALIFY_OWN_INTERACTIVE_BATCHES === '1'
        ? [[writer.local.deviceId, 'approve-poll'], [replica.local.deviceId, 'approve-poll']] : []),
      [writer.local.deviceId, 'revoke']]);
    console.log('PASS explicit protected preload revoke closes both local sender and real remote recipient');
  } finally {
    controller.abort();
    for (const runtime of runtimes.values()) await runtime.stop();
    for (const close of closers.reverse()) close();
    panel.destroy();
  }
}

function localMailbox(context, { reversePending = false } = {}) {
  const packets = new Map();
  const reverseOrder = [];
  const settled = new Map();
  const submits = [];
  let reads = 0, acknowledgements = 0, keepAck = false;
  const { profileId, senderDeviceId, recipientDeviceId, routeRevision } = context;
  function validate({ address, routeRevision: revision, expiresAtMs }) {
    assert.equal(revision, routeRevision);
    assert.equal(address.senderProfileId, profileId);
    assert.equal(address.recipientProfileId, profileId);
    assert.equal(address.senderDeviceId, senderDeviceId);
    assert.equal(address.recipientDeviceId, recipientDeviceId);
    assert(expiresAtMs <= context.expiresAtMs);
    return address.envelopeId;
  }
  return {
    submits,
    counts: () => [reads, acknowledgements],
    acceptAck: () => { keepAck = true; },
    forSender: Object.freeze({ role: 'sender', deviceId: senderDeviceId, context, requireCurrent: () => true,
      async submit(input, { withSend }) {
        const envelopeId = validate(input);
        await withSend(() => {
          submits.push(Buffer.from(input.ciphertext));
          const existing = packets.get(envelopeId);
          if (existing) assert.deepEqual(existing, input);
          else {
            packets.set(envelopeId, input);
            if (reversePending) reverseOrder.unshift(envelopeId);
          }
        });
        if (submits.length === 1) throw new Error('fixture lost submit reply');
        return { status: 'accepted' };
      },
    }),
    forRecipient: Object.freeze({ role: 'recipient', deviceId: recipientDeviceId, context, requireCurrent: () => true,
      async pending(cursor) {
        if (!reversePending) {
          assert.equal(cursor, null);
          return { items: [...packets.values()].map(({ address, expiresAtMs, routeRevision }) => ({ address, expiresAtMs, routeRevision })),
            nextCursor: null };
        }
        const from = cursor === null ? 0 : reverseOrder.indexOf(cursor) + 1;
        if (cursor !== null) assert.ok(from > 0);
        const ids = reverseOrder.slice(from).filter(id => packets.has(id));
        const items = ids.slice(0, 8).map(id => {
          const { address, expiresAtMs, routeRevision } = packets.get(id);
          return { address, expiresAtMs, routeRevision };
        });
        return { items, nextCursor: ids.length > 8 ? ids[7] : null };
      },
      async fetch(reference, { withSend }) {
        const envelopeId = validate(reference);
        let saved;
        await withSend(() => { reads++; saved = packets.get(envelopeId); });
        assert(saved);
        return { ciphertext: Buffer.from(saved.ciphertext), expiresAtMs: saved.expiresAtMs };
      },
      async acknowledge(reference, { withSend }) {
        const envelopeId = validate(reference);
        if (!keepAck) throw new Error('fixture deferred ACK before handoff');
        await withSend(() => {
          const saved = packets.get(envelopeId);
          if (!saved) {
            assert.equal(settled.get(envelopeId), reference.digest);
            return;
          }
          assert.equal(sha(saved.ciphertext), reference.digest);
          settled.set(envelopeId, reference.digest);
          packets.delete(envelopeId);
          acknowledgements++;
        });
        return { status: 'acknowledged' };
      },
    }),
    reference() {
      assert.equal(packets.size, 1);
      const { address, expiresAtMs, routeRevision } = packets.values().next().value;
      return { address, expiresAtMs, routeRevision };
    },
  };
}

async function exercise() {
  const publisherBatch = process.argv.includes('--presence-publisher-batch');
  const signalPackage = path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE);
  assert.equal(JSON.parse(readFileSync(path.join(signalPackage, 'package.json'), 'utf8')).version, '0.108.7');
  const api = require(signalPackage);
  const native = require(path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE));
  const temporaryHTTPS = process.argv.includes('--temporary-relay-https');
  const input = process.argv.includes('--relay-https') || temporaryHTTPS ? JSON.parse(readFileSync(0, 'utf8')) : null;
  const presenceActivity = process.argv.includes('--presence-activity');
  if (presenceActivity) assert.equal(input, null, 'the activity variant uses isolated in-memory transport');
  const root = temporaryHTTPS ? identity(input.rootSeed) : input ? { deviceKey: input.roster.root } : identity();
  const mainDevice = identity(input?.writerSeed);
  const ownDevice = identity(input?.replicaSeed);
  const thirdDevice = presenceActivity ? identity() : null;
  const stranger = identity();
  const profile = { profileId: friendsProfileIdForRoot(root.deviceKey), profileKey: root.deviceKey };
  let activityNow = Date.now();
  const clock = presenceActivity ? () => activityNow : Date.now;
  const proof = input?.roster ?? roster(root, mainDevice, [mainDevice, ownDevice, ...(thirdDevice ? [thirdDevice] : [])], clock() + 120_000);
  const parties = [];
  let mailbox;
  try {
    const writer = await initializeParty({ name: 'writer', native, api, device: mainDevice, profile, proof, clock });
    parties.push(writer);
    const replica = await initializeParty({ name: 'replica', native, api, device: ownDevice, profile, proof, clock });
    parties.push(replica);
    assert.equal(writer.rosterHead, replica.rosterHead);
    if (temporaryHTTPS) return await exerciseTemporaryOwnDeviceHTTPS({ input, api, writer, replica, root, profile, clock });
    if (process.argv.includes('--temporary-room')) {
      assert.equal(input, null);
      return await exerciseTemporaryOwnDevice({ api, writer, replica, mainDevice, ownDevice, root, profile, clock });
    }
    if (input) {
      assert.equal(profile.profileId, input.profileId);
      assert.equal(writer.rosterHead, input.rosterHead);
    }
    const context = { profileId: profile.profileId, senderDeviceId: mainDevice.deviceId, recipientDeviceId: ownDevice.deviceId,
      rosterHead: writer.rosterHead,
      route: input ? { origin: input.origin, relayId: input.relayId, generationId: input.generationId, tlsFingerprint: input.tlsFingerprint }
        : { origin: 'https://relay.pawtalk.net', relayId: id(), generationId: id(), tlsFingerprint: id() },
      routeRevision: input?.routeRevision ?? 11, expiresAtMs: input?.expiresAtMs ?? clock() + 60_000 };
    const signal = new AbortController().signal;
    let active = true;
    const reverseContext = input?.reverseRouteRevision === undefined ? null : { ...context,
      senderDeviceId: context.recipientDeviceId, recipientDeviceId: context.senderDeviceId,
      routeRevision: input.reverseRouteRevision, expiresAtMs: input.reverseExpiresAtMs };
    const rawControlTLS = input && fixtureTLS({ origin: input.dialOrigin, certPem: input.certPem }, context.route.origin,
      context.route.tlsFingerprint, { pinOnly: true });
    const openControlTLS = rawControlTLS && ((...args) => {
      openedPermissions++;
      return rawControlTLS(...args);
    });
    if (input) {
      for (const party of parties) {
        const admissions = new FriendsRelayAdmissions({ storage: party.storage, profileId: profile.profileId, clock });
        const saved = await admissions.save({ expectedRevision: 0, requireCurrent: () => true, signal,
          result: { origin: input.origin, relayId: input.relayId, generationId: input.generationId,
            fingerprint: input.tlsFingerprint, grantId: input.grantId, profileId: profile.profileId,
            deviceId: party.local.deviceId, expiresAtMs: input.expiresAtMs },
        });
        assert.equal(saved.status, 'saved');
      }
    }
    function resolver(party, device, peer, selected = context, publishIdentity = true) {
      const permissionReaders = new WeakMap();
      const readPermission = input && device.deviceId === party.local.deviceId
        ? claim => {
          const { deviceId, role } = claim;
          if (role !== (deviceId === selected.senderDeviceId ? 'sender' : 'recipient')) return null;
          const storage = party.storage;
          let reader = permissionReaders.get(storage);
          if (!reader) {
            reader = createAdmittedOwnDeviceSyncPermissionReader({
              identity: { get: () => profile }, devices: party.devices, rosters: party.rosters, storage, api,
              admissions: new FriendsRelayAdmissions({ storage, profileId: profile.profileId, clock }),
              profileId: profile.profileId, deviceId, role,
              requireCurrent: () => active && party.storage === storage,
              senderDeviceId: selected.senderDeviceId, recipientDeviceId: selected.recipientDeviceId,
              route: selected.route, openTLS: openControlTLS, clock, publishIdentity,
            });
            permissionReaders.set(storage, reader);
          }
          return reader(claim);
        }
        : () => ({ context: selected, peerSignalProof: peer.proof,
          requireCurrent: () => active, withCurrent: work => active ? work() : null });
      return createFriendsOwnDeviceSyncAuthority({ api, clock, rosters: party.rosters,
        identity: { get: () => profile },
        devices: device.deviceId === party.local.deviceId ? party.devices
          : { get: () => ({ profileId: profile.profileId, deviceId: device.deviceId, deviceKey: device.deviceKey }) },
        readPermission,
      });
    }
    const acquire = (resolver, role) => resolver.acquire({ profileId: profile.profileId, role, signal, requireCurrent: () => true });
    const mainAuthority = resolver(writer, mainDevice, replica);
    const replicaAuthority = resolver(replica, ownDevice, writer);
    assert.equal(await acquire(mainAuthority, 'recipient'), null, 'source is not its own receiver');
    assert.equal(await acquire(resolver(replica, stranger, writer), 'recipient'), null, 'unconfirmed third device has no grant');
    if (input) {
      assert.equal(await acquire(mainAuthority, 'sender'), null, 'opposite device has yet to publish its Signal proof');
      const readOnly = resolver(replica, ownDevice, writer, context, false);
      assert.equal((await acquire(readOnly, 'recipient'))?.deviceId, ownDevice.deviceId);
      assert.equal(await acquire(mainAuthority, 'sender'), null, 'read-only activity authorization did not publish the replica identity');
      assert.equal((await acquire(replicaAuthority, 'recipient'))?.deviceId, ownDevice.deviceId);
      const ready = await acquire(mainAuthority, 'sender');
      assert.deepEqual(ready?.context, context, 'Relay permission lookup must match the independent operator-approved route');
    }
    mailbox = input ? await httpsMailbox(input, context, async (role, openTLS) => {
      const authority = role === 'sender' ? mainAuthority : replicaAuthority;
      const devices = role === 'sender' ? writer.devices : replica.devices;
      return openOwnDeviceRelayMailbox({ capability: await acquire(authority, role), devices, openTLS, signal });
    }) : localMailbox(context, { reversePending: publisherBatch });
    const previewCapability = await acquire(mainAuthority, 'sender');
    assert.ok(previewCapability, 'the negative preview gate requires a qualified exact-device capability');
    assert.throws(() => createDMOwnDeviceSync({ api, storage: writer.storage, capability: previewCapability,
      clock, preview: { category: 'own-preview', peerId: id() } }),
    /Invalid protected own-device sync record/);
    console.log('PASS explicit own-preview option cannot borrow a qualified own-device capability or fall into nickname sync');
    const transport = role => mailbox.transport?.(role) ?? (role === 'sender' ? mailbox.forSender : mailbox.forRecipient);
    const exchangePreKey = input?.ownDevicePreKey ? async publication => {
      const sender = await transport('sender');
      const recipient = await transport('recipient');
      assert.equal(sender.supportsPreKey, true);
      assert.equal(recipient.supportsPreKey, true);
      assert.equal(sender.publishSignalPreKey, undefined);
      assert.equal(recipient.claimSignalPreKey, undefined);
      const guard = { signal, withSend: start => start() };
      const attemptId = id();
      assert.equal(await sender.claimSignalPreKey(attemptId, guard), null);
      await recipient.publishSignalPreKey(signFriendsSignalPreKeyProof({
        devicePrivateKey: ownDevice.privateKey, relayId: context.route.relayId, generationId: context.route.generationId,
        profileId: context.profileId, deviceId: ownDevice.deviceId, rosterHead: context.rosterHead,
        expiresAtMs: Math.min(context.expiresAtMs, clock() + 30_000), classification: 'ordinary', ...publication,
      }), guard);
      const first = await sender.claimSignalPreKey(attemptId, guard);
      const retry = await sender.claimSignalPreKey(attemptId, guard);
      assert.equal(first.bundle.preKeyId(), 21);
      assert.deepEqual(retry.bundle.preKeyPublic().serialize(), first.bundle.preKeyPublic().serialize());
      assert.equal(retry.expiresAtMs, first.expiresAtMs);
      return first.bundle;
    } : undefined;
    let openEstablishedPinWorker;
    const bootstrap = reverseContext ? async () => {
      const mainReverse = resolver(writer, mainDevice, replica, reverseContext);
      function controlledAuthority(party, selected, peerSignalProof, time = clock) {
        return createFriendsOwnDeviceSyncAuthority({ api, clock: time, rosters: party.rosters, devices: party.devices,
          identity: { get: () => profile }, readPermission: () => ({ context: selected, peerSignalProof,
            requireCurrent: () => active, withCurrent: work => active ? work() : null }) });
      }
      const parked = await initializeParty({ name: 'unconsumed-bootstrap', native, api, device: mainDevice, profile, proof, clock });
      parties.push(parked);
      let controlledNow = clock();
      const time = () => controlledNow;
      const originalDeadline = controlledNow + 500;
      const attempts = [];
      async function plan(revision, expiry) {
        const selected = { ...context, routeRevision: revision, expiresAtMs: expiry };
        const response = { ...reverseContext, routeRevision: revision, expiresAtMs: expiry };
        const authority = controlledAuthority(parked, selected, replica.proof, time);
        const forward = await acquire(authority, 'sender');
        const reverse = await acquire(controlledAuthority(parked, response, replica.proof, time), 'recipient');
        const engine = createDMOwnDeviceBootstrap({ api, clock: time, storage: parked.storage, forward, reverse });
        const transport = { context: selected, deviceId: mainDevice.deviceId, role: 'sender', requireCurrent: () => active,
          async claimSignalPreKey(attemptId, { withSend }) {
            await withSend(() => attempts.push(attemptId));
            return null;
          } };
        return (expiresAtMs) => engine.stage({ transport, expiresAtMs, signal });
      }
      const originalPlan = await plan(41, originalDeadline);
      const replacementPlan = await plan(42, originalDeadline + 500);
      assert.deepEqual(await originalPlan(controlledNow + 100), { status: 'retry' });
      controlledNow += 200;
      assert.deepEqual(await replacementPlan(originalDeadline + 300), { status: 'unavailable' });
      assert.equal(attempts.length, 1, 'a new scope cannot re-claim during the earlier paired permission');
      controlledNow = originalDeadline;
      assert.deepEqual(await originalPlan(originalDeadline - 400), { status: 'unavailable' });
      assert.deepEqual(await replacementPlan(originalDeadline + 300), { status: 'retry' });
      assert.deepEqual(await replacementPlan(originalDeadline + 300), { status: 'retry' });
      assert.equal(attempts.length, 3);
      assert.notEqual(attempts[0], attempts[1]);
      assert.equal(attempts[1], attempts[2], 'retry reuses only the current reserved claim');
      console.log('PASS expired never-encrypted bootstrap can be replaced only after its paired permission expires');
      let selected = false;
      let heldSelection = false;
      let workerOpens = 0;
      const peerFor = party => party === writer ? ownDevice.deviceId : mainDevice.deviceId;
      const scopeFor = party => ({ storage: party.storage, profileId: profile.profileId, localDeviceId: party.local.deviceId,
        signal, requireCurrent: () => active });
      const createWorker = async (party, selectedPeer = peerFor(party), sharedPinPolicy, sharedUnpinPolicy) => {
        const store = party.storage;
        const scope = scopeFor(party);
        const choice = await readOwnDeviceRelayChoice(scope, peerFor(party));
        const requireCurrent = () => active && selected && store === party.storage;
        return createNativeFriendsOwnDeviceBootstrapWorker({ api, identity: { get: () => profile }, devices: party.devices,
          rosters: party.rosters, storage: store, clock, signal, packetTTL: sharedUnpinPolicy ? 45_000 : 15_000, preKeyTTL: 30_000, sharedPinPolicy,
          ...(sharedUnpinPolicy && { sharedUnpinPolicy, sharedUnpinProgress: {} }),
          selection: { profileId: profile.profileId, deviceId: party.local.deviceId, route: choice.route,
            peerDeviceId: selectedPeer, requireCurrent,
            withCurrent: work => requireCurrent() && heldSelection ?
              retainOwnDeviceRelayChoice({ ...scope, requireCurrent }, peerFor(party), choice, work) : null },
          openTLS: (...args) => { workerOpens++; return rawControlTLS(...args); } });
      };
      assert.equal(await createWorker(writer), null, 'no current selection means no permission lookups or prekey work');
      assert.equal(workerOpens, 0);
      selected = true;
      const panel = new BrowserWindow({ show: false, webPreferences: {
        preload: path.resolve(__dirname, '../electron/preload.cjs'), contextIsolation: true, sandbox: true, nodeIntegration: false,
      } });
      let selectedParty = writer;
      let confirmed = 0;
      registerFriendsOwnDeviceRelayIPC({ ipcMain,
        authorized: event => assert.equal(event.senderFrame, panel.webContents.mainFrame),
        captureDocument: () => () => assert.equal(panel.isDestroyed(), false),
        captureForeground: () => () => assert.equal(panel.isDestroyed(), false),
        captureAccess: () => () => assert.equal(active, true),
        withSelectionAccess: select => select(scopeFor(selectedParty)),
        identity: { get: () => profile }, devices: { get: key => selectedParty.devices.get(key) },
        rosters: { readStoredProof: input => selectedParty.rosters.readStoredProof(input),
          useCurrentDevice: (input, work) => selectedParty.rosters.useCurrentDevice(input, work) },
        async confirmChoice(choice) {
          assert.deepEqual(choice, { route: context.route, peerDeviceId: peerFor(selectedParty) });
          confirmed++;
          return true;
        },
      });
      const run = script => panel.webContents.executeJavaScript(script);
      const listChoices = party => run(`window.desktop.listFriendsOwnDeviceRelays(${JSON.stringify(profile.profileId)},
        ${JSON.stringify(peerFor(party))}, ${JSON.stringify(context.rosterHead)}, null)`);
      try {
        await panel.loadURL('data:text/html,' + encodeURIComponent('<!doctype html><title>Paw own-device Relay</title>'));
        for (const party of [writer, replica]) {
          selectedParty = party;
          const page = await listChoices(party);
          assert.equal(page.status, 'ready');
          assert.equal(page.choices.length, 1);
          assert.deepEqual(page.choices[0].route, context.route);
          const choiceToken = JSON.stringify(page.choices[0].token);
          assert.deepEqual(await run(`window.desktop.applyFriendsOwnDeviceRelay(${choiceToken})`), { status: 'selected' });
          assert.deepEqual(await run(`window.desktop.applyFriendsOwnDeviceRelay(${choiceToken})`), { status: 'unavailable' });
          assert.deepEqual(await readOwnDeviceRelayChoice(scopeFor(party), peerFor(party)), { revision: 1, route: context.route });
        }
        assert.equal(confirmed, 2);
      } finally {
        panel.destroy();
      }
      const staleSelection = await createWorker(writer);
      try {
        assert.deepEqual(await staleSelection.poll(), { status: 'unavailable' });
        assert.equal(workerOpens, 0, 'a retired protected selection must be checked before dialing');
      } finally {
        await staleSelection.close();
      }
      heldSelection = true;
      const unknownPeer = await createWorker(writer, stranger.deviceId);
      try {
        assert.deepEqual(await unknownPeer.poll(), { status: 'awaiting-permission' });
        assert.equal(workerOpens, 0, 'an unconfirmed sibling cannot use the selected route');
      } finally {
        await unknownPeer.close();
      }
      let initiator;
      let responder;
      let responseViewer;
      try {
        const expiresAtMs = clock() + 15_000;
        const opposite = await acquire(mainReverse, 'recipient');
        const original = await acquire(mainAuthority, 'sender');
        assert.throws(() => createDMOwnDeviceBootstrap({ api, storage: writer.storage, clock, forward: opposite, reverse: original }),
          /Invalid protected own-device Signal bootstrap/);
        initiator = await createWorker(writer);
        responder = await createWorker(replica);
        assert.deepEqual(await responder.poll(), { status: 'establishing' }); // Native prekey is allocated, signed and published.
        assert.deepEqual(await initiator.poll(), { status: 'establishing' }); // First submit succeeds but its reply is lost.
        const preConfirmation = createDMOwnDeviceSync({ api, storage: writer.storage, clock,
          capability: await acquire(mainAuthority, 'sender') });
        assert.deepEqual(await preConfirmation.stageNickname({ operationId: randomBytes(16).toString('hex'),
          expectedRevision: 0, nickname: 'must not leave before Signal confirmation', expiresAtMs }), { status: 'unavailable' });
        const initial = await mailbox.reference();
        const observe = { signal, withSend: start => start() };
        const before = await (await transport('recipient')).fetch(initial, observe);
        assert.equal(before.ciphertext[0], api.CiphertextMessageType.PreKey);
        await initiator.close();
        await writer.storage.close();
        writer.storage = writer.open('open');
        initiator = await createWorker(writer);
        assert.deepEqual(await initiator.poll(), { status: 'establishing' });
        assert.deepEqual(await mailbox.reference(), initial);
        const retried = await (await transport('recipient')).fetch(initial, observe);
        assert.deepEqual(retried.ciphertext, before.ciphertext);
        assert.deepEqual(await responder.poll(), { status: 'establishing' }); // Both the forward ACK and reverse submit replies are lost.
        assert.deepEqual(await (await transport('recipient')).pending(), { items: [], nextCursor: null });
        responseViewer = await openOwnDeviceRelayMailbox({ capability: await acquire(mainReverse, 'recipient'),
          devices: writer.devices, openTLS: rawControlTLS, signal });
        const responses = await responseViewer.pending();
        assert.equal(responses.items.length, 1, 'same responder pass delivers the already staged reply');
        const replyBefore = await responseViewer.fetch(responses.items[0], observe);
        assert.equal(replyBefore.ciphertext[0], api.CiphertextMessageType.Whisper);
        await responder.close();
        await replica.storage.close();
        replica.storage = replica.open('open');
        responder = await createWorker(replica);
        const preConfirmationRecipient = createDMOwnDeviceSync({ api, storage: replica.storage, clock,
          capability: await acquire(replicaAuthority, 'recipient') });
        assert.deepEqual(await preConfirmationRecipient.readNickname(), { status: 'unavailable' });
        assert.deepEqual(await responder.poll(), { status: 'ready' }); // Exact stored first ACK and reverse outbox resume.
        assert.deepEqual(await responseViewer.pending(), responses);
        assert.deepEqual(await responseViewer.fetch(responses.items[0], observe), replyBefore);
        assert.deepEqual(await initiator.poll(), { status: 'ready' });
        assert.deepEqual(await responseViewer.pending(), { items: [], nextCursor: null });
        assert.deepEqual(initiator.status(), { status: 'ready' });
        assert.deepEqual(responder.status(), { status: 'ready' });
        const stable = workerOpens;
        assert.deepEqual(await initiator.poll(), { status: 'ready' });
        assert.deepEqual(await responder.poll(), { status: 'ready' });
        assert.equal(workerOpens, stable, 'a completed pair does not churn role sessions');
        const checked = Promise.withResolvers();
        const resumedScope = scopeFor(writer);
        const desktopRuntime = createFriendsOwnDeviceRelayRuntime({ withAccess: run => run(resumedScope),
          identity: { get: () => profile }, devices: writer.devices, rosters: writer.rosters, api, clock,
          policy: { packetTTL: 15_000, preKeyTTL: 30_000 }, mayRun: () => active && selected, openTLS: rawControlTLS,
          async openWorker(input) {
            const worker = await createNativeFriendsOwnDeviceBootstrapWorker(input);
            assert.ok(worker);
            return { ...worker, async poll() { const outcome = await worker.poll(); checked.resolve(outcome); return outcome; } };
          },
        });
        let resumeDeadline;
        try {
          desktopRuntime.wake();
          const expired = new Promise((_resolve, reject) => {
            resumeDeadline = setTimeout(() => reject(new Error('Main supervisor did not resume the retained choice')), 8000);
          });
          assert.deepEqual(await Promise.race([checked.promise, expired]), { status: 'ready' });
        } finally {
          clearTimeout(resumeDeadline);
          await desktopRuntime.stop();
        }
        selected = false;
        assert.deepEqual(await initiator.poll(), { status: 'unavailable' });
        assert.equal(workerOpens, stable, 'a revoked selection performs no further handoff');
        const renewedContext = { ...context, route: { ...context.route, tlsFingerprint: id() },
          routeRevision: context.routeRevision + 1, expiresAtMs: Math.min(context.expiresAtMs, clock() + 30_000) };
        async function renewedProgress(peerSignalProof) {
          // Use the real protected native roster, credential and Signal
          // records with a separately controlled fresh admission snapshot.
          const renewed = controlledAuthority(writer, renewedContext, peerSignalProof);
          const capability = await acquire(renewed, 'sender');
          assert.ok(capability, 'the independent renewed permission remains valid before the local Signal pin check');
          const history = { peerId: id(), transferId: randomBytes(16).toString('hex'), requireCurrent: () => active };
          return createDMOwnDeviceSync({ api, clock, storage: writer.storage, capability, history }).readHistoryProgress();
        }
        assert.deepEqual(await renewedProgress(replica.proof),
          { status: 'progress', stagedThrough: 0, relayAcceptedThrough: 0 });
        const changedSignalProof = signFriendsSignalIdentityProof({ ...replica.local, rosterHead: context.rosterHead,
          signalPublicKey: Buffer.from(api.PrivateKey.generate().getPublicKey().serialize()).toString('base64url'),
          devicePrivateKey: ownDevice.privateKey });
        assert.deepEqual(await renewedProgress(changedSignalProof), { status: 'unavailable' });
        mailbox.resetAndLoseNextAnswers();
        openEstablishedPinWorker = (party, policy, unpinPolicy) => {
          selected = true;
          return createWorker(party, peerFor(party), policy, unpinPolicy);
        };
        console.log(`PASS protected Relay selection through native preload, then native worker PreKey/Whisper restart and Main supervisor ready resume (${workerOpens} worker TLS opens)`);
      } finally {
        responseViewer?.close();
        await Promise.all([initiator?.close(), responder?.close()]);
      }
    } : undefined;
    await establish({ api, writer, replica, clock, exchangePreKey, bootstrap });
    if (input?.sharedUnpinPair) {
      await exerciseNativeSharedUnpin({ manifest: input.sharedUnpinPair, owner: identity(input.sharedUnpinPair.rootSeed),
        partyIdentity: identity(), writer, replica, context, clock, signal, openWorker: openEstablishedPinWorker,
        openReceiver: async () => openOwnDeviceRelayMailbox({ capability: await acquire(replicaAuthority, 'recipient'),
          devices: replica.devices, openTLS: rawControlTLS, signal }) });
      return;
    }
    if (presenceActivity) {
      // Three independent native stores on one signed roster. The mailbox and
      // grants are fixture-scoped; no external contact or live Relay is claimed.
      const third = await initializeParty({ name: 'activity-replica', native, api, device: thirdDevice, profile, proof, clock });
      parties.push(third);
      assert.equal(third.rosterHead, context.rosterHead);
      await establish({ api, writer, replica: third, clock });
      const current = () => active;
      const limits = { maxAgeMs: 10_000, maxActivityAgeMs: 2_000, maxFutureSkewMs: 5 };
      const fields = { version: 1, profileId: context.profileId, writerDeviceId: mainDevice.deviceId, rosterHead: context.rosterHead,
        epoch: 1, previous: null, minimumRevision: 0, validFromMs: clock() - 1, validUntilMs: context.expiresAtMs };
      const designation = { ...fields, signature: signFrame(root.privateKey, presencePublisherFrame(fields)) };
      const scopeFor = party => ({ profileId: context.profileId, deviceId: party.local.deviceId, storage: party.storage,
        signal, requireCurrent: current });
      const makeProvider = (party, enabled = true, preparePresenceProjection) => createFriendsOwnPresenceProvider({ identity: { get: () => profile },
        devices: party.devices, rosters: party.rosters, withAccess: work => work({ ...scopeFor(party), localDeviceId: party.local.deviceId }),
        readPublisherProof: () => designation, clock, requestTTL: 40_000, ...(enabled && { activityReports: limits }),
        ...(preparePresenceProjection && { preparePresenceProjection }) });
      const author = makeProvider(writer);
      const confirmed = { revision: 1, mode: 'available', shareLastActivity: true };
      const changes = { profileId: context.profileId, current, save: true, details: { mode: confirmed.mode, shareLastActivity: true } };
      assert.deepEqual(await author.profilePolicy(changes), { status: 'confirmed' });

      function link(party, peer, forward, outboundMailbox) {
        const reverse = { ...forward, senderDeviceId: forward.recipientDeviceId, recipientDeviceId: forward.senderDeviceId,
          routeRevision: forward.routeRevision + 1 };
        return { party, provider: makeProvider(party), forward, reverse, outboundMailbox, activityMailbox: localMailbox(reverse),
          sendPolicy: resolver(writer, mainDevice, party, forward), receivePolicy: resolver(party, peer, writer, forward),
          sendActivity: resolver(party, peer, writer, reverse), receiveActivity: resolver(writer, mainDevice, party, reverse),
          replicaProgress: {}, authorProgress: {} };
      }
      const thirdForward = { ...context, recipientDeviceId: thirdDevice.deviceId, routeRevision: context.routeRevision + 2 };
      const firstLink = link(replica, ownDevice, context, mailbox);
      const secondLink = link(third, thirdDevice, thirdForward, localMailbox(thirdForward));
      const links = [firstLink, secondLink];
      async function opened(party, provider) {
        const result = await provider.openPresence(scopeFor(party));
        assert.ok(result?.current());
        return result;
      }

      // Provision the same confirmed policy through its authenticated canonical
      // decoder and the exact fixture capability; policy synchronization over
      // Signal is exercised separately by --presence-dispatch/--presence-requests.
      for (const item of links) {
        const { policy } = await opened(item.party, item.provider);
        const capability = await acquire(item.receivePolicy, 'recipient');
        assert.ok(capability);
        const reference = { address: address(writer.local, item.party.local), expiresAtMs: item.forward.expiresAtMs,
          routeRevision: item.forward.routeRevision };
        const plaintext = encodeOwnPresencePolicyEnvelope(item.forward, policy.authorization, reference, confirmed);
        try {
          const authority = readOwnDeviceSyncAuthority(capability);
          assert.deepEqual(await authority.withCurrent(() => item.party.storage.transaction(tx =>
            policy.stageReceivedFromTransaction(tx, { capability, reference, plaintext, requireCurrent: current }), () =>
            policy.assertTransportCurrent(capability, 'recipient', current, reference.expiresAtMs))), { status: 'applied' });
        } finally { plaintext.fill(0); }
        assert.equal(await item.provider.recordPawActivity(scopeFor(item.party), clock()), false, 'no invented initial action');
      }

      async function poll(item, isAuthor, provider = isAuthor ? author : item.provider) {
        const party = isAuthor ? writer : item.party;
        const forward = await acquire(isAuthor ? item.sendPolicy : item.receivePolicy, isAuthor ? 'sender' : 'recipient');
        const reverse = await acquire(isAuthor ? item.receiveActivity : item.sendActivity, isAuthor ? 'recipient' : 'sender');
        assert.ok(forward && reverse);
        await dispatchFriendsOwnPresence({ api, storage: party.storage, provider, forward, reverse, signal, requireCurrent: current,
          progress: isAuthor ? item.authorProgress : item.replicaProgress, clock, async openTransport(capability) {
            const selected = capability.context.routeRevision === item.forward.routeRevision ? item.outboundMailbox : item.activityMailbox;
            return capability.role === 'sender' ? selected.forSender : selected.forRecipient;
          } });
      }
      async function receiver(item) {
        const capability = await acquire(item.receiveActivity, 'recipient');
        assert.ok(capability);
        const { policy } = await opened(writer, author);
        return createDMOwnDeviceSync({ api, storage: writer.storage, capability, clock,
          presenceChange: { kind: 'activity', policy, requireCurrent: current, limits } });
      }
      async function project(selected, { retired = false, foreignHead = false } = {}) {
        let snapshotCurrent = true;
        const publisher = makeProvider(writer, true, async () => {
          const capabilities = [];
          for (const item of selected) {
            const capability = await acquire(item.receiveActivity, 'recipient');
            assert.ok(capability);
            capabilities.push(capability);
          }
          return { profileKey: profile.profileKey, roster: proof, capabilities,
            current: () => current() && snapshotCurrent,
            async readCapabilities(_tx, localRosterHead) {
              assert.equal(localRosterHead, context.rosterHead);
              return capabilities.filter(capability => readOwnDeviceSyncAuthority(capability).current() === true);
            } };
        });
        const source = await publisher.openContactPublication(scopeFor(writer));
        assert.ok(source?.current());
        if (retired) snapshotCurrent = false;
        const requireCurrent = current;
        assert.equal(source.current(), !retired);
        return writer.rosters.useCurrentDevice({ localProfileId: profile.profileId, pinnedRoot: profile.profileKey,
          proof, deviceId: mainDevice.deviceId, nowMs: clock() }, matched => {
          assert.equal(matched.rosterHead, context.rosterHead);
          return writer.storage.transaction(tx => source.readActivity(tx,
            { localRosterHead: foreignHead ? id() : matched.rosterHead, requireCurrent }), () => {
            assert.ok(requireCurrent());
          });
        });
      }
      const unavailable = { status: 'unavailable' };
      assert.deepEqual(await project(links), unavailable, 'absence of all observations is not offline');

      activityNow += 10;
      const firstAt = clock();
      assert.equal(await firstLink.provider.recordPawActivity(scopeFor(replica), firstAt), true);
      assert.equal(await firstLink.provider.recordPawActivity(scopeFor(replica), firstAt), false);
      const disabled = makeProvider(replica, false);
      assert.equal(disabled.recordPawActivity, undefined);
      await poll(firstLink, false, disabled);
      assert.equal(firstLink.activityMailbox.submits.length, 0, 'old provider configuration must not start activity delivery');
      await poll(firstLink, false);
      assert.equal(firstLink.activityMailbox.submits.length, 1, 'lost submit response retains the original packet');
      const firstCiphertext = firstLink.activityMailbox.submits[0];
      assert.equal(firstCiphertext[0], api.CiphertextMessageType.Whisper);
      assert.equal(firstCiphertext.includes(Buffer.from(String(firstAt))), false);
      await replica.storage.close();
      replica.storage = replica.open('open');
      await poll(firstLink, false);
      assert.equal(firstLink.activityMailbox.submits.length, 2);
      assert.deepEqual(firstLink.activityMailbox.submits[1], firstCiphertext);
      const firstReference = firstLink.activityMailbox.reference();
      assert.deepEqual(await (await receiver(firstLink)).receive({ reference: firstReference,
        transport: firstLink.activityMailbox.forRecipient, signal }), { status: 'retry' });
      assert.deepEqual(firstLink.activityMailbox.counts(), [1, 0]);
      assert.deepEqual(await project(links), { status: 'available', expiresAtMs: firstAt + limits.maxActivityAgeMs, lastActivityAtMs: firstAt });
      await writer.storage.close();
      writer.storage = writer.open('open');
      firstLink.activityMailbox.acceptAck();
      assert.deepEqual(await (await receiver(firstLink)).receive({ reference: firstReference,
        transport: firstLink.activityMailbox.forRecipient, signal }), { status: 'duplicate', acknowledged: true });
      assert.deepEqual(firstLink.activityMailbox.counts(), [1, 1], 'receipt resumes after reopen without another decrypt');
      await poll(firstLink, false);
      assert.equal(firstLink.activityMailbox.submits.length, 2, 'accepted activity does not republish on polling');

      activityNow += 10;
      const secondAt = clock();
      assert.equal(await secondLink.provider.recordPawActivity(scopeFor(third), secondAt), true);
      await poll(secondLink, false);
      await poll(secondLink, false);
      assert.equal(secondLink.activityMailbox.submits.length, 2);
      assert.deepEqual(secondLink.activityMailbox.submits[0], secondLink.activityMailbox.submits[1]);
      secondLink.activityMailbox.acceptAck();
      await poll(secondLink, true);
      assert.equal(secondLink.activityMailbox.counts()[1], 1, 'designated author dispatch commits the second distinct device');
      await writer.storage.close();
      writer.storage = writer.open('open');
      assert.deepEqual(await project(links), { status: 'available', expiresAtMs: firstAt + limits.maxActivityAgeMs, lastActivityAtMs: secondAt });
      assert.deepEqual(await project([firstLink]), { status: 'available', expiresAtMs: firstAt + limits.maxActivityAgeMs, lastActivityAtMs: firstAt },
        'a missing exact route cannot disclose the other device activity');
      activityNow = firstAt + limits.maxActivityAgeMs;
      assert.deepEqual(await project([firstLink]), unavailable, 'expired packet does not produce offline');
      assert.deepEqual(await project(links), { status: 'available', expiresAtMs: secondAt + limits.maxActivityAgeMs, lastActivityAtMs: secondAt });
      assert.deepEqual(await project(links, { retired: true }), unavailable);
      assert.deepEqual(await project(links, { foreignHead: true }), unavailable);
      activityNow++;
      const ownAt = clock();
      assert.equal(await author.recordPawActivity(scopeFor(writer), ownAt), true);
      assert.deepEqual(await project([]), { status: 'available', expiresAtMs: ownAt + limits.maxActivityAgeMs + 1, lastActivityAtMs: ownAt });
      assert.deepEqual(await author.profilePolicy({ ...changes, details: { mode: 'invisible', shareLastActivity: false } }), { status: 'confirmed' });
      assert.deepEqual(await project(links), unavailable, 'confirmed invisible policy immediately suppresses the still-fresh report');
      console.log('PASS three own-device native Signal/SQLCipher private activity fixture: exact retry, receipt reopen, distinct routes, expiry and invisible policy');
      return;
    }
    const publisherCheckpoint = process.argv.includes('--presence-publisher-checkpoint');
    if (publisherBatch || publisherCheckpoint || process.argv.includes('--presence-publisher-handoff')) {
      assert.equal(input, null, 'the publisher handoff uses isolated own-device mailbox transport');
      const rootKey = root.privateKey.export({ format: 'der', type: 'pkcs8' });
      try { await writer.credentials.save('pawtalk:friends:root:v1', rootKey.toString('base64url')); } finally { rootKey.fill(0); }
      await replica.credentials.save('pawtalk:friends:root:v1', JSON.stringify({
        version: 3, profileKey: profile.profileKey, deviceId: ownDevice.deviceId, deviceKey: ownDevice.deviceKey,
        rosterHead: context.rosterHead, pairingFingerprint: id(),
      }));
      const source = new FriendsIdentity(writer.credentials);
      const linked = new FriendsIdentity(replica.credentials);
      let now = clock();
      const time = () => now;
      const current = () => active;
      const inputFor = (party, targetDeviceId = mainDevice.deviceId) => ({
        profileId: context.profileId, targetDeviceId, expectedRosterHead: context.rosterHead, assignmentTTL: 1000,
        storage: party.storage, devices: party.devices, rosters: party.rosters, requireCurrent: current, clock: time,
      });
      const makeProvider = (party, identity) => createFriendsOwnPresenceProvider({ identity, devices: party.devices, rosters: party.rosters,
        withAccess: work => work({ storage: party.storage, profileId: context.profileId, signal, requireCurrent: current,
          localDeviceId: party.local.deviceId }), publisherHandoff: true,
        readPublisherProof: fields => identity.readPresencePublisher({ ...fields, clock: time }), clock: time, requestTTL: 1000 });
      const publisher = makeProvider(writer, source), subscriber = makeProvider(replica, linked);
      const savePolicy = (provider, mode) => provider.profilePolicy({ profileId: context.profileId, save: true, current,
        details: { mode, shareLastActivity: false } });
      const publisherScope = party => ({ storage: party.storage, profileId: context.profileId,
        deviceId: party.local.deviceId, signal, requireCurrent: current });
      const contact = (party, provider) => provider.openContactPublication(publisherScope(party));
      assert.equal(await linked.canIssuePresencePublisher(inputFor(replica)), false);
      assert.equal(await linked.previewPresencePublisherAssignment(inputFor(replica)), null);
      const initial = await source.previewPresencePublisherAssignment(inputFor(writer));
      assert.ok(initial?.expectedOffer);
      await writer.storage.close();
      writer.storage = writer.open('open');
      assert.deepEqual(await source.applyPresencePublisherAssignment({ ...inputFor(writer), expectedOffer: initial.expectedOffer }), { status: 'assigned' });
      assert.deepEqual(await savePolicy(publisher, 'available'), { status: 'confirmed' });
      const oldPublication = await contact(writer, publisher);
      assert.ok(oldPublication);
      const successor = await source.previewPresencePublisherAssignment(inputFor(writer, ownDevice.deviceId));
      const superseded = await source.previewPresencePublisherAssignment(inputFor(writer));
      assert.equal(successor.startsAtMs, initial.expiresAtMs, 'the next publisher waits for the full previous lease');
      assert.deepEqual(await source.applyPresencePublisherAssignment({ ...inputFor(writer, ownDevice.deviceId),
        expectedOffer: successor.expectedOffer }), { status: 'assigned' });
      assert.deepEqual(await source.applyPresencePublisherAssignment({ ...inputFor(writer), expectedOffer: superseded.expectedOffer }),
        { status: 'unavailable' });
      const read = (identity, party) => identity.readPresencePublisher({ profileId: context.profileId, deviceId: party.local.deviceId,
        storage: party.storage, rosterHead: context.rosterHead, clock: time, current });
      assert.equal((await read(source, writer)).length, 1, 'scheduled assignment is not current yet');
      now = successor.startsAtMs + 1;
      assert.equal((await read(source, writer))?.at(-1)?.epoch, 2);
      assert.equal(await read(linked, replica), null);
      const engine = async (party, authority, role) => createDMOwnDeviceSync({ api, storage: party.storage,
        capability: await acquire(authority, role), clock: time, presenceChange: { kind: 'publisher', requireCurrent: current,
          profileKey: profile.profileKey, roster: proof } });
      const reverse = { ...context, senderDeviceId: context.recipientDeviceId, recipientDeviceId: context.senderDeviceId,
        routeRevision: context.routeRevision + 1 };
      const reverseMailbox = localMailbox(reverse);
      const progress = new Map(parties.map(party => [party, {}]));
      const publisherPacketTTL = 200;
      async function poll(party, provider) {
        const isWriter = party === writer;
        const forward = await acquire(isWriter ? mainAuthority : replicaAuthority, isWriter ? 'sender' : 'recipient');
        const backward = await acquire(resolver(party, isWriter ? mainDevice : ownDevice, isWriter ? replica : writer, reverse),
          isWriter ? 'recipient' : 'sender');
        await dispatchFriendsOwnPresence({ api, storage: party.storage, provider, forward, reverse: backward, signal, requireCurrent: current,
          progress: progress.get(party), clock: time, packetTTL: publisherPacketTTL, async openTransport(capability) {
            const selected = capability.context.routeRevision === context.routeRevision ? mailbox : reverseMailbox;
            return capability.role === 'sender' ? selected.forSender : selected.forRecipient;
          } });
      }
      if (publisherBatch || publisherCheckpoint) {
        const finalEpoch = publisherBatch ? 16 : 33;
        let currentOffer = successor;
        for (let epoch = 3; epoch <= finalEpoch; epoch++) {
          assert.ok(await publisher.openPresence(publisherScope(writer)), 'confirm the exact currently active ancestry before pruning');
          if (epoch === 17 || epoch === 33) {
            assert.deepEqual(await savePolicy(publisher, epoch === 17 ? 'dnd' : 'away'), { status: 'confirmed' });
          }
          const target = epoch === finalEpoch ? ownDevice.deviceId : mainDevice.deviceId;
          const fields = inputFor(writer, target);
          const offer = await source.previewPresencePublisherAssignment(fields);
          assert.equal(offer.startsAtMs, currentOffer.expiresAtMs, 'reviewed renewals do not overlap');
          assert.deepEqual(await source.applyPresencePublisherAssignment({ ...fields, expectedOffer: offer.expectedOffer }), { status: 'assigned' });
          if (epoch === 17 || epoch === 33) {
            await writer.storage.close();
            writer.storage = writer.open('open');
            assert.equal((await read(source, writer)).at(-1).epoch, epoch - 1, 'scheduled checkpoint preserves the current publisher across reopen');
          }
          now = offer.startsAtMs + 1;
          currentOffer = offer;
          const chain = await read(source, writer);
          assert.equal(chain.at(-1).epoch, epoch);
          if (epoch === 17 || epoch === 33) assert.equal(chain.length, 1, 'checkpoint compacts the active transfer');
        }
        assert.equal(await read(linked, replica), null);
        assert.equal(await replica.storage.transaction(tx => tx.getState('own-presence-publisher', context.profileId)), null);
        if (publisherBatch) {
          await poll(writer, publisher);
          assert.equal(mailbox.submits.length, 1, 'a lost response stops the batch at the exact queued page');
          await writer.storage.close();
          writer.storage = writer.open('open');
          now++;
          await poll(writer, publisher);
          assert.equal(mailbox.submits.length, 17, 'the second pass retries the first page and sends the other 15');
          assert.deepEqual(mailbox.submits[0], mailbox.submits[1]);
          mailbox.acceptAck();
          await poll(replica, subscriber);
          assert.deepEqual(mailbox.counts(), [31, 16], 'one reverse-order scan plus one authenticated retry per deferred page');
          const received = await read(linked, replica);
          assert.equal(received?.length, 16);
          assert.deepEqual(received, await read(source, writer));
          assert.equal(received.at(-1).writerDeviceId, ownDevice.deviceId);
          console.log('PASS 16 bounded publisher pages, exact lost-reply retry, and reverse-order native Signal/SQLCipher assembly in one receive poll');
          return;
        }
        const checkpointSender = await engine(writer, mainAuthority, 'sender');
        const queuedWithOldDeadline = await checkpointSender.planPublisherHandoff();
        assert.ok(queuedWithOldDeadline.expiresAtMs - now > publisherPacketTTL);
        assert.deepEqual(await checkpointSender.stagePublisherHandoff(queuedWithOldDeadline, { packetTTL: publisherPacketTTL }),
          { status: 'unavailable' });
        assert.deepEqual(await checkpointSender.stagePublisherHandoff(queuedWithOldDeadline), { status: 'staged', revision: 1 });
        assert.equal(await checkpointSender.planPublisherHandoff({ packetTTL: publisherPacketTTL }), null);
        now = queuedWithOldDeadline.expiresAtMs - publisherPacketTTL;
        assert.deepEqual(await checkpointSender.planPublisherHandoff({ packetTTL: publisherPacketTTL }), queuedWithOldDeadline);
        await poll(writer, publisher);
        mailbox.acceptAck();
        await poll(replica, subscriber);
        assert.deepEqual(mailbox.counts(), [1, 1]);
        const received = await read(linked, replica);
        assert.equal(received.length, 1);
        assert.equal(received[0].version, 2);
        assert.equal(received[0].epoch, 33);
        assert.equal(received[0].minimumRevision, 3);
        assert.equal(received[0].writerDeviceId, ownDevice.deviceId);
        assert.deepEqual(await savePolicy(subscriber, 'dnd'), { status: 'confirmed' });
        const publication = await contact(replica, subscriber);
        assert.deepEqual(await replica.storage.transaction(tx => publication.readPolicy(tx, { requireCurrent: current })),
          { revision: 4, mode: 'dnd', shareLastActivity: false });
        assert.equal((await read(source, writer))[0].priorDigests, received[0].priorDigests);
        now = currentOffer.startsAtMs - 1;
        assert.equal(await read(source, writer), null, 'the durable epoch 33 closes a rolled-back clock on the issuer');
        assert.equal(await (await engine(writer, mainAuthority, 'sender')).planPublisherHandoff(), null);
        now = currentOffer.expiresAtMs;
        assert.equal(await read(linked, replica), null);
        console.log('PASS two publisher checkpoints compacted epoch 33 to one native Signal page, preserved confirmed floor, and bootstrapped a clean linked device');
        return;
      }
      let sender = await engine(writer, mainAuthority, 'sender');
      let receiver = await engine(replica, replicaAuthority, 'recipient');
      const expiresAtMs = successor.expiresAtMs;
      const first = await sender.planPublisherHandoff({ packetTTL: publisherPacketTTL });
      assert.equal(first.page, 1);
      assert.equal(first.expiresAtMs, now + publisherPacketTTL);
      await poll(writer, publisher);
      assert.equal(mailbox.submits.length, 1);
      await writer.storage.close();
      writer.storage = writer.open('open');
      sender = await engine(writer, mainAuthority, 'sender');
      now += 1;
      assert.deepEqual(await sender.planPublisherHandoff({ packetTTL: publisherPacketTTL }), first);
      assert.deepEqual(await sender.stagePublisherHandoff(first), { status: 'already-staged', revision: 1 });
      assert.deepEqual(await sender.sendPending({ transport: mailbox.forSender, signal }), { status: 'relay-accepted', revision: 1 });
      assert.deepEqual(mailbox.submits[0], mailbox.submits[1]);
      assert.equal(mailbox.submits[0].includes(Buffer.from(mainDevice.deviceId)), false);
      mailbox.acceptAck();
      const old = mailbox.reference();
      await poll(replica, subscriber);
      assert.deepEqual(mailbox.counts(), [1, 1]);
      assert.equal(await read(linked, replica), null, 'partial ancestry cannot appoint an author');
      await replica.storage.close();
      replica.storage = replica.open('open');
      receiver = await engine(replica, replicaAuthority, 'recipient');
      const second = await sender.planPublisherHandoff({ packetTTL: publisherPacketTTL });
      assert.equal(second.page, 2);
      assert.equal(second.expiresAtMs, first.expiresAtMs);
      assert.deepEqual(await sender.stagePublisherHandoff(second), { status: 'staged', revision: 2 });
      active = false;
      assert.deepEqual(await sender.sendPending({ transport: mailbox.forSender, signal }), { status: 'unavailable' });
      active = true;
      await poll(writer, publisher);
      await poll(replica, subscriber);
      assert.deepEqual(mailbox.counts(), [2, 2]);
      assert.deepEqual(await read(linked, replica), await read(source, writer));
      assert.deepEqual(await receiver.receive({ reference: old, transport: mailbox.forRecipient, signal }),
        { status: 'duplicate', acknowledged: true });
      assert.equal((await read(linked, replica)).at(-1).writerDeviceId, ownDevice.deviceId);
      assert.equal((await read(linked, replica)).at(-1).minimumRevision, 1);
      assert.equal(await oldPublication.current(), false);
      assert.deepEqual(await savePolicy(subscriber, 'away'), { status: 'confirmed' });
      const publication = await contact(replica, subscriber);
      assert.equal(publication.publisherProofs.length, 2);
      assert.deepEqual(await replica.storage.transaction(tx => publication.readPolicy(tx, { requireCurrent: current })),
        { revision: 2, mode: 'away', shareLastActivity: false });
      assert.equal(await sender.planPublisherHandoff({ packetTTL: publisherPacketTTL }), null);
      now = first.expiresAtMs;
      const offeredAgain = await sender.planPublisherHandoff({ packetTTL: publisherPacketTTL });
      assert.equal(offeredAgain.page, 1, 'a recipient returning after the Relay deadline can still obtain the chain');
      assert.equal(offeredAgain.expiresAtMs, now + publisherPacketTTL);
      assert.notEqual(offeredAgain.operationId, first.operationId);
      assert.deepEqual(await savePolicy(subscriber, 'invisible'), { status: 'confirmed' });
      assert.equal(await replica.storage.transaction(tx => publication.readPolicy(tx, { requireCurrent: current })), null);
      const approvalFrame = friendsRosterWriterFrame(profile.profileKey, proof.approval);
      const authorityId = createHash('sha256').update(approvalFrame).update(Buffer.from(proof.approval.signature, 'base64url')).digest('hex');
      const updated = { revision: proof.record.revision + 1, predecessor: context.rosterHead, expiresAtMs: proof.record.expiresAtMs,
        devices: [{ deviceId: mainDevice.deviceId, deviceKey: mainDevice.deviceKey }] };
      updated.signature = signFrame(mainDevice.privateKey, friendsRosterRecordFrame(profile.profileKey, authorityId, updated));
      const revoked = { ...proof, record: updated };
      for (const party of parties) {
        assert.equal((await party.rosters.observe({ localProfileId: profile.profileId, pinnedRoot: profile.profileKey,
          proof: revoked, headProof: proof, nowMs: time() })).decision, 'accepted');
      }
      assert.equal(await source.previewPresencePublisherAssignment(inputFor(writer, ownDevice.deviceId)), null);
      assert.equal(await contact(replica, subscriber), null);
      assert.equal(await acquire(mainAuthority, 'sender'), null);
      now = expiresAtMs;
      assert.equal(await read(linked, replica), null);
      console.log('PASS root-issued epoch 2 publisher assignment with protected reopen, stale preview and linked-device encrypted chain import');
      return;
    }
    if (process.argv.includes('--presence-dispatch')) {
      assert.equal(input, null, 'the dispatch presence variant uses isolated in-memory transport');
      const requestContext = { ...context, senderDeviceId: context.recipientDeviceId, recipientDeviceId: context.senderDeviceId,
        routeRevision: context.routeRevision + 1 };
      const requestMailbox = localMailbox(requestContext);
      const issuer = resolver(replica, ownDevice, writer, requestContext);
      const receiveRequest = resolver(writer, mainDevice, replica, requestContext);
      const fields = { version: 1, profileId: context.profileId, writerDeviceId: mainDevice.deviceId, rosterHead: context.rosterHead,
        epoch: 1, previous: null, minimumRevision: 0, validFromMs: clock() - 1, validUntilMs: context.expiresAtMs };
      const signed = key => ({ ...fields, signature: signFrame(key, presencePublisherFrame(fields)) });
      let designation = signed(mainDevice.privateKey);
      let queued = 0;
      const makeProvider = party => createFriendsOwnPresenceProvider({ identity: { get: () => profile }, devices: party.devices,
        rosters: party.rosters, withAccess: work => work({ profileId: context.profileId, localDeviceId: party.local.deviceId,
          storage: party.storage, signal, requireCurrent: () => active }),
        clock, readPublisherProof: () => designation, requestTTL: 40_000, onQueued: () => { queued++; } });
      const author = makeProvider(writer);
      const device = makeProvider(replica);
      const changes = { profileId: context.profileId, details: { mode: 'invisible', shareLastActivity: false }, current: () => active };
      const unknown = { status: 'unavailable' };
      const waiting = { status: 'pending-confirmation' };
      assert.deepEqual(await device.profilePolicy({ ...changes, save: true }), unknown, 'the roster author cannot self-appoint');
      designation = signed(root.privateKey);
      assert.deepEqual(await device.profilePolicy({ ...changes, save: false }), unknown);
      assert.equal(await replica.storage.transaction(tx => tx.getState('own-presence-publisher', context.profileId)), null);
      assert.deepEqual(await device.profilePolicy({ ...changes, save: true }), waiting);
      assert.equal(queued, 1);
      await replica.storage.close();
      replica.storage = replica.open('open');
      assert.deepEqual(await device.profilePolicy({ ...changes, save: false }), waiting);
      const progress = new Map(parties.map(party => [party, {}]));
      async function poll(party, provider) {
        const isWriter = party === writer;
        const forward = await acquire(isWriter ? mainAuthority : replicaAuthority, isWriter ? 'sender' : 'recipient');
        const reverse = await acquire(isWriter ? receiveRequest : issuer, isWriter ? 'recipient' : 'sender');
        await dispatchFriendsOwnPresence({ api, storage: party.storage, provider, forward, reverse, signal, requireCurrent: () => active,
          progress: progress.get(party), clock, async openTransport(capability) {
            const selected = capability.context.routeRevision === context.routeRevision ? mailbox : requestMailbox;
            return capability.role === 'sender' ? selected.forSender : selected.forRecipient;
          } });
      }
      const ordinary = createDMOwnDeviceSync({ api, storage: replica.storage, capability: await acquire(issuer, 'sender'), clock });
      const nickname = { operationId: randomBytes(16).toString('hex'), expectedRevision: 0, nickname: 'Unrelated own-device item',
        expiresAtMs: context.expiresAtMs - 1000 };
      assert.deepEqual(await ordinary.stageNickname(nickname), { status: 'staged', revision: 1 });
      assert.deepEqual(await ordinary.sendPending({ transport: requestMailbox.forSender, signal }), { status: 'retry' });
      assert.deepEqual(await ordinary.sendPending({ transport: requestMailbox.forSender, signal }), { status: 'relay-accepted', revision: 1 });
      requestMailbox.acceptAck();
      const unrelated = requestMailbox.reference();
      await poll(replica, device);
      assert.equal(requestMailbox.submits.length, 3);
      const review = { profileId: context.profileId, requesterId: ownDevice.deviceId, current: () => active };
      await poll(writer, author);
      assert.equal(requestMailbox.counts()[1], 1, 'presence did not acknowledge the unrelated item');
      const ordinaryReader = createDMOwnDeviceSync({ api, storage: writer.storage, capability: await acquire(receiveRequest, 'recipient'), clock });
      assert.deepEqual(await ordinaryReader.receive({ reference: unrelated, transport: requestMailbox.forRecipient, signal }),
        { status: 'applied', acknowledged: true }, 'the other consumer still decrypts the skipped Signal key');
      await writer.storage.close();
      writer.storage = writer.open('open');
      const request = await author.readRequest(review);
      assert.equal(request.status, 'pending');
      assert.deepEqual(await device.profilePolicy({ ...changes, save: false }), waiting);
      assert.deepEqual(await author.confirmRequest({ ...review, requestId: request.request.requestId, current: () => false }), unknown);
      assert.equal((await author.confirmRequest({ ...review, requestId: request.request.requestId })).status, 'confirmed');
      await poll(writer, author);
      assert.equal(mailbox.submits.length, 1, 'lost confirmation submit retained for retry');
      await writer.storage.close();
      writer.storage = writer.open('open');
      await poll(writer, author);
      assert.deepEqual(mailbox.submits[0], mailbox.submits[1]);
      assert.equal(mailbox.submits[0].includes(Buffer.from('invisible')), false);
      await poll(replica, device);
      assert.deepEqual(await device.profilePolicy({ ...changes, save: false }), { status: 'confirmed' });
      assert.deepEqual(mailbox.counts(), [1, 0], 'confirmation is durable before the acknowledgement');
      await replica.storage.close();
      replica.storage = replica.open('open');
      mailbox.acceptAck();
      await poll(replica, device);
      assert.deepEqual(mailbox.counts(), [1, 1], 'confirmation acknowledgement resumes without another fetch after reopening');
      assert.deepEqual(await device.profilePolicy({ ...changes, save: false, details: { ...changes.details, mode: 'away' } }), unknown);
      console.log('PASS root-authorized presence dispatch, pending then confirmed across two native profiles and opaque unrelated delivery');
      return;
    }
    if (process.argv.includes('--presence-requests')) {
      assert.equal(input, null, 'the presence variant uses isolated in-memory transport');
      const requestContext = { ...context, senderDeviceId: context.recipientDeviceId, recipientDeviceId: context.senderDeviceId,
        routeRevision: context.routeRevision + 1 };
      const requester = resolver(replica, ownDevice, writer, requestContext);
      const requestRecipient = resolver(writer, mainDevice, replica, requestContext);
      const authorization = { profileId: context.profileId, writerDeviceId: mainDevice.deviceId, rosterHead: context.rosterHead,
        authorizationId: id(), authorizationRevision: 1, minimumRevision: 0, validUntilMs: context.expiresAtMs };
      let policyCurrent = true;
      const requireCurrent = () => policyCurrent;
      const policy = party => createFriendsOwnPresencePolicy({ storage: party.storage, profileId: context.profileId,
        deviceId: party.local.deviceId, authorization, requireAuthorizationCurrent: requireCurrent, clock });
      const syncPresence = async (party, owner, role, kind) => createDMOwnDeviceSync({ api, storage: party.storage, clock,
        capability: await acquire(owner, role), presenceChange: { kind, policy: policy(party), requireCurrent } });
      const operationId = randomBytes(16).toString('hex');
      const expiresAtMs = clock() + 40_000;
      const request = { requestId: operationId, expectedRevision: 0, mode: 'invisible', shareLastActivity: false };
      const pending = { status: 'pending', request, expiresAtMs };
      const unavailable = { status: 'unavailable' };
      assert.deepEqual(await policy(replica).confirmPending({ requesterId: ownDevice.deviceId, requestId: operationId, requireCurrent }), unavailable);
      assert.deepEqual(await policy(replica).queueRequest({ input: request, expiresAtMs, requireCurrent }), { status: 'pending' });
      await replica.storage.close();
      replica.storage = replica.open('open');
      assert.deepEqual(await policy(replica).readPending({ requireCurrent }), pending);
      assert.deepEqual(await policy(writer).readPending({ requesterId: ownDevice.deviceId, requireCurrent }), unavailable);
      assert.deepEqual(await policy(replica).readConfirmed({ requireCurrent }), unavailable);
      const requestMailbox = localMailbox(requestContext);
      let requestSender = await syncPresence(replica, requester, 'sender', 'request');
      const requestReader = await syncPresence(writer, requestRecipient, 'recipient', 'request');
      assert.deepEqual(await requestSender.stagePresenceChange({ operationId, expiresAtMs }), { status: 'staged', revision: 1 });
      policyCurrent = false;
      assert.deepEqual(await requestSender.sendPending({ transport: requestMailbox.forSender, signal }), unavailable);
      assert.equal(requestMailbox.submits.length, 0);
      policyCurrent = true;
      assert.deepEqual(await requestSender.sendPending({ transport: requestMailbox.forSender, signal }), { status: 'retry' });
      await replica.storage.close();
      replica.storage = replica.open('open');
      requestSender = await syncPresence(replica, requester, 'sender', 'request');
      assert.deepEqual(await requestSender.stagePresenceChange({ operationId, expiresAtMs }), { status: 'already-staged', revision: 1 });
      assert.deepEqual(await requestSender.sendPending({ transport: requestMailbox.forSender, signal }), { status: 'relay-accepted', revision: 1 });
      assert.deepEqual(requestMailbox.submits[0], requestMailbox.submits[1]);
      assert.equal(requestMailbox.submits[0].includes(Buffer.from('invisible')), false);
      const requestRef = requestMailbox.reference();
      assert.deepEqual(await requestReader.receive({ reference: requestRef, transport: requestMailbox.forRecipient, signal }), { status: 'retry' });
      await writer.storage.close();
      writer.storage = writer.open('open');
      requestMailbox.acceptAck();
      const requestReaderAfterRestart = await syncPresence(writer, requestRecipient, 'recipient', 'request');
      assert.deepEqual(await requestReaderAfterRestart.receive({ reference: requestRef, transport: requestMailbox.forRecipient, signal }),
        { status: 'duplicate', acknowledged: true });
      assert.deepEqual(requestMailbox.counts(), [1, 1]);
      assert.deepEqual(await policy(writer).readPending({ requesterId: ownDevice.deviceId, requireCurrent }), pending);
      assert.deepEqual(await policy(writer).confirmPending({ requesterId: ownDevice.deviceId, requestId: '0'.repeat(32), requireCurrent }), unavailable);
      const result = { status: 'confirmed', policy: { revision: 1, mode: 'invisible', shareLastActivity: false } };
      const confirmationSender = await syncPresence(writer, mainAuthority, 'sender', 'confirmation');
      assert.deepEqual(await confirmationSender.stagePresenceChange({ operationId, expiresAtMs }), unavailable);
      assert.deepEqual(await policy(writer).confirmPending({ requesterId: ownDevice.deviceId, requestId: operationId, requireCurrent }), result);
      assert.deepEqual(await policy(replica).readPending({ requireCurrent }), pending);
      assert.deepEqual(await policy(replica).readConfirmed({ requireCurrent }), unavailable);
      assert.deepEqual(await confirmationSender.stagePresenceChange({ operationId, expiresAtMs }), { status: 'staged', revision: 1 });
      assert.deepEqual(await confirmationSender.sendPending({ transport: mailbox.forSender, signal }), { status: 'retry' });
      assert.deepEqual(await confirmationSender.sendPending({ transport: mailbox.forSender, signal }), { status: 'relay-accepted', revision: 1 });
      const confirmationReader = await syncPresence(replica, replicaAuthority, 'recipient', 'confirmation');
      mailbox.acceptAck();
      const firstConfirmation = mailbox.reference();
      assert.deepEqual(await confirmationReader.receive({ reference: firstConfirmation, transport: mailbox.forRecipient, signal }),
        { status: 'confirmed', acknowledged: true });
      assert.deepEqual(await policy(replica).readPending({ requireCurrent }), { ...pending, status: 'confirmed' });
      assert.deepEqual(await policy(replica).readConfirmed({ requireCurrent }), result);
      assert.equal(mailbox.submits[0].includes(Buffer.from('invisible')), false);
      const next = { ...request, requestId: randomBytes(16).toString('hex'), expectedRevision: 1, mode: 'away' };
      assert.deepEqual(await policy(replica).queueRequest({ input: next, expiresAtMs, requireCurrent }), { status: 'pending' });
      assert.deepEqual(await requestSender.stagePresenceChange({ operationId: next.requestId, expiresAtMs }), { status: 'staged', revision: 2 });
      assert.deepEqual(await requestSender.sendPending({ transport: requestMailbox.forSender, signal }), { status: 'relay-accepted', revision: 2 });
      assert.deepEqual(await requestReaderAfterRestart.receive({ reference: requestMailbox.reference(), transport: requestMailbox.forRecipient, signal }),
        { status: 'pending', acknowledged: true });
      const updated = { status: 'confirmed', policy: { revision: 2, mode: 'away', shareLastActivity: false } };
      assert.deepEqual(await policy(writer).confirmPending({ requesterId: ownDevice.deviceId, requestId: next.requestId, requireCurrent }), updated);
      assert.deepEqual(await confirmationSender.stagePresenceChange({ operationId: next.requestId, expiresAtMs }), { status: 'staged', revision: 2 });
      assert.deepEqual(await confirmationSender.sendPending({ transport: mailbox.forSender, signal }), { status: 'relay-accepted', revision: 2 });
      assert.deepEqual(await confirmationReader.receive({ reference: mailbox.reference(), transport: mailbox.forRecipient, signal }),
        { status: 'confirmed', acknowledged: true });
      assert.deepEqual(await confirmationReader.receive({ reference: firstConfirmation, transport: mailbox.forRecipient, signal }),
        { status: 'duplicate', acknowledged: true });
      assert.deepEqual(await policy(replica).readConfirmed({ requireCurrent }), updated);
      console.log('PASS native protected own-device presence request, author confirmation, private return and retry across SQLCipher reopen');
      return;
    }
    assert.throws(() => createDMOwnDeviceSync({ api, storage: writer.storage,
      capability: { context, role: 'sender', deviceId: mainDevice.deviceId } }), /Invalid protected own-device sync record/);
    const sync = async (party, authority, role) => createDMOwnDeviceSync({ api, storage: party.storage,
      capability: await acquire(authority, role), clock });
    let sender = await sync(writer, mainAuthority, 'sender');
    let receiver = await sync(replica, replicaAuthority, 'recipient');
    const publication = { operationId: randomBytes(16).toString('hex'), expectedRevision: 0, nickname: 'Paw fixture profile',
      expiresAtMs: clock() + (input ? 15_000 : 30_000) };
    assert.deepEqual(await sender.stageNickname(publication), { status: 'staged', revision: 1 });
    assert.deepEqual(await sender.sendPending({ transport: await transport('recipient'), signal }), { status: 'unavailable' });
    const currentSender = await transport('sender');
    assert.deepEqual(await sender.sendPending({ transport: { ...currentSender, context: { ...context, routeRevision: context.routeRevision + 1 } }, signal }),
      { status: 'unavailable' });
    assert.deepEqual(await sender.sendPending({ transport: await transport('sender'), signal }), { status: 'retry' });
    assert.equal(mailbox.submits.length, 1);
    await writer.storage.close();
    writer.storage = writer.open('open');
    sender = await sync(writer, mainAuthority, 'sender');
    assert.deepEqual(await sender.stageNickname(publication), { status: 'already-staged', revision: 1 });
    assert.deepEqual(await sender.stageNickname({ ...publication, nickname: 'Altered replay' }), { status: 'unavailable' });
    assert.deepEqual(await sender.sendPending({ transport: await transport('sender'), signal }), { status: 'relay-accepted', revision: 1 });
    assert.equal(mailbox.submits.length, 2);
    assert.deepEqual(mailbox.submits[0], mailbox.submits[1]);
    const reference = await mailbox.reference();
    assert.deepEqual(await receiver.receive({ reference, transport: await transport('recipient'), signal }), { status: 'retry' });
    const expected = { status: 'ready', revision: 1, nickname: publication.nickname };
    assert.deepEqual(await receiver.readNickname(), expected);
    assert.deepEqual(mailbox.counts(), [1, 0]);
    await replica.storage.close();
    replica.storage = replica.open('open');
    receiver = await sync(replica, replicaAuthority, 'recipient');
    mailbox.acceptAck();
    assert.deepEqual(await receiver.receive({ reference, transport: await transport('recipient'), signal }), { status: 'duplicate', acknowledged: true });
    assert.deepEqual(mailbox.counts(), [1, 1]);
    if (input) assert.deepEqual(await (await transport('recipient')).pending(), { items: [], nextCursor: null });
    assert.deepEqual(await receiver.readNickname(), expected);
    const second = { ...publication, operationId: randomBytes(16).toString('hex'), nickname: 'Updated fixture profile' };
    assert.deepEqual(await sender.stageNickname(second), { status: 'unavailable' });
    assert.deepEqual(await sender.stageNickname({ ...second, expectedRevision: 1 }), { status: 'staged', revision: 2 });
    assert.deepEqual(await sender.sendPending({ transport: await transport('sender'), signal }), { status: 'relay-accepted', revision: 2 });
    assert.deepEqual(await receiver.receive({ reference: await mailbox.reference(), transport: await transport('recipient'), signal }),
      { status: 'applied', acknowledged: true });
    assert.deepEqual(await receiver.receive({ reference, transport: await transport('recipient'), signal }),
      { status: 'duplicate', acknowledged: true });
    assert.deepEqual(mailbox.counts(), [2, 2], 'the older acknowledged version cannot fetch or advance the ratchet again');
    assert.deepEqual(await receiver.readNickname(), { status: 'ready', revision: 2, nickname: second.nickname });
    if (input && process.env.PAWTALK_QUALIFY_OWN_SHARED_PIN === '1') {
      const peer = identity();
      const peerId = friendsProfileIdForRoot(peer.deviceKey);
      const { profileId } = profile;
      const observedAt = clock();
      const room = party => ({ profileId, peerId, deviceId: party.local.deviceId, friendSinceMs: observedAt - (party === writer ? 7 : 5) });
      const reference = { authorProfileId: peerId, messageId: id() };
      const referenceEvent = newSharedPinChange({ ...reference, actorProfileId: peerId, actorDeviceId: peer.deviceId, pinned: true }, [profileId, peerId]);
      const acceptedRequest = { requestId: id(), requestDigest: id(), senderProfileId: peerId, recipientProfileId: profileId,
        issuedAtMs: observedAt - 9, expiresAtMs: observedAt + 50000, status: 'accepted' };
      let episodeId;
      for (const party of [writer, replica]) {
        const { friendSinceMs } = room(party);
        const pair = { localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0,
          revision: 1, changedAtMs: friendSinceMs, friendSinceMs, requests: [acceptedRequest] };
        const derived = acceptedFriendsEpisode(pair, profileId, peerId);
        assert.match(derived, /^[a-f0-9]{64}$/);
        episodeId ??= derived;
        assert.equal(derived, episodeId, 'distinct local acceptance times must identify the same signed friendship episode');
        const pairs = new FriendsPairStore({ storage: party.storage, localProfileId: profileId });
        assert.equal(await pairs.compareAndSetPair(profileId, peerId, null, { peerRoot: peer.deviceKey, peerTrust: 'tofu', pair }), true);
        await party.storage.transaction(async tx => {
          await tx.saveIncoming({ senderProfileId: peerId, senderDeviceId: peer.deviceId, recipientProfileId: profileId,
            recipientDeviceId: party.local.deviceId, envelopeId: id() }, { messageId: reference.messageId,
            text: 'Independently received exact Friends text', digest: id(), receipt: Buffer.of(1) });
          await tx.allowSharedPinTextReference({ ...room(party), ...reference });
          assert.deepEqual(await settleSharedPin(tx, room(party), reference, { incoming: referenceEvent, referenceAvailable: true,
            authorization: id(), actorDeviceId: peer.deviceId, nowMs: clock(), expiresAtMs: clock() + 10000 }), { changed: true });
        });
      }
      const change = await writer.storage.transaction(tx => stageOwnSharedPin(tx, room(writer), reference, false));
      const winner = party => party.storage.transaction(tx => readSharedPinWinner(tx, room(party), reference));
      assert.equal((await winner(replica)).pinned, true);
      const limit = { allowSender: true, allowRecipient: true };
      function pinScope(party, role, confirmedEpisode = episodeId, pairRevision = 1) {
        return { peerId, friendSinceMs: room(party).friendSinceMs, pairRevision, eventId: change.eventId, ...reference, episodeId: confirmedEpisode,
          requireCurrent: scope => active && scope.peerId === peerId && scope.eventId === change.eventId &&
            scope.episodeId === confirmedEpisode && scope.context.senderDeviceId === writer.local.deviceId &&
            scope.context.recipientDeviceId === replica.local.deviceId && scope.role === role &&
            (role === 'sender' ? limit.allowSender : limit.allowRecipient) };
      }
      async function openPin(party, authority, role, confirmedEpisode = episodeId, pairRevision = 1) {
        assert.equal(typeof party.storage.delivery, 'function', 'protected database reopen did not expose native delivery');
        const capability = await acquire(authority, role);
        assert.ok(capability, `protected ${role} permission unavailable after ${openedPermissions} permissions and ${openedMailboxes} mailbox opens`);
        return createDMOwnDeviceSync({ api, storage: party.storage, capability, clock,
          sharedPin: pinScope(party, role, confirmedEpisode, pairRevision) });
      }
      async function applyFromReadyWorker(party, role, approval) {
        const reports = [];
        const worker = await openEstablishedPinWorker(party, {
          readApproved({ context: actual, role: requested }) {
            if (role !== requested || actual.senderDeviceId !== context.senderDeviceId || actual.recipientDeviceId !== context.recipientDeviceId) return null;
            return approval;
          },
          onResult(value) { reports.push(value.result); },
        });
        assert.ok(worker, 'the fixture explicitly reselected the protected own-device route');
        try { assert.deepEqual(await worker.poll(), { status: 'ready' }); }
        finally { await worker.close(); }
        assert.ok(reports.length <= 1);
        return reports[0];
      }
      const pinWriter = await openPin(writer, mainAuthority, 'sender');
      const request = { operationId: randomBytes(16).toString('hex'), expiresAtMs: clock() + 15000 };
      assert.deepEqual(await pinWriter.stageSharedPin(request), { status: 'staged', revision: 1 });
      await writer.storage.close();
      writer.storage = writer.open('open');
      limit.allowSender = false;
      const senderApproval = { ...request, scope: pinScope(writer, 'sender') };
      assert.equal(await applyFromReadyWorker(writer, 'sender', senderApproval), undefined);
      limit.allowSender = true;
      const submission = await applyFromReadyWorker(writer, 'sender', senderApproval);
      assert.equal(submission?.status, 'relay-accepted');
      const pinReference = await mailbox.reference(submission.reference.address.envelopeId);
      assert.deepEqual(pinReference, submission.reference);
      const badPair = await openPin(replica, replicaAuthority, 'recipient', episodeId, 2);
      assert.deepEqual(await badPair.receive({ reference: pinReference, transport: await transport('recipient'), signal }), { status: 'unavailable' });
      const badEpisode = await openPin(replica, replicaAuthority, 'recipient', id());
      assert.deepEqual(await badEpisode.receive({ reference: pinReference, transport: await transport('recipient'), signal }), { status: 'unavailable' });
      assert.equal((await winner(replica)).pinned, true);
      limit.allowRecipient = false;
      const recipientApproval = { envelopeId: pinReference.address.envelopeId, expiresAtMs: pinReference.expiresAtMs, scope: pinScope(replica, 'recipient') };
      assert.equal(await applyFromReadyWorker(replica, 'recipient', recipientApproval), undefined);
      limit.allowRecipient = true;
      assert.deepEqual(await applyFromReadyWorker(replica, 'recipient', recipientApproval), { status: 'applied', acknowledged: true });
      await replica.storage.close();
      replica.storage = replica.open('open');
      const pinReader = await openPin(replica, replicaAuthority, 'recipient');
      assert.deepEqual(await pinReader.receive({ reference: pinReference, transport: await transport('recipient'), signal }), { status: 'duplicate', acknowledged: true });
      assert.deepEqual(await winner(replica), change);
      const replicaPairs = new FriendsPairStore({ storage: replica.storage, localProfileId: profileId });
      const prior = await replicaPairs.readPair(profileId, peerId);
      const closedAt = clock();
      assert.equal(await replicaPairs.compareAndSetPair(profileId, peerId, prior, { ...prior, pair: { ...prior.pair,
        blocked: true, friendSinceMs: null, closedThroughMs: closedAt, changedAtMs: closedAt, revision: 2,
        requests: [{ ...acceptedRequest, status: 'closed' }] } }), true);
      assert.deepEqual(await pinReader.receive({ reference: pinReference, transport: await transport('recipient'), signal }), { status: 'unavailable' });
      console.log('PASS authorized own-device shared unpin arrived over HTTPS and survived recipient and sender SQLCipher reopen');
      return;
    }
    const peerId = id();
    const oldIncoming = { senderProfileId: peerId, senderDeviceId: id(), recipientProfileId: profile.profileId,
      recipientDeviceId: writer.local.deviceId, envelopeId: id() };
    const oldOutgoing = { senderProfileId: profile.profileId, senderDeviceId: writer.local.deviceId, recipientProfileId: peerId,
      recipientDeviceId: oldIncoming.senderDeviceId, envelopeId: id() };
    const incomingId = id();
    const outgoingId = id();
    const historyAt = clock();
    await writer.storage.transaction(async tx => {
      await tx.saveIncoming(oldIncoming, { messageId: incomingId, text: 'Old incoming message', digest: id(), receipt: Buffer.of(1) });
      await tx.saveOutgoing(oldOutgoing, Buffer.of(2));
      await tx.saveOutgoingHistory(oldOutgoing, { messageId: outgoingId, text: 'Old outgoing reply', sentAtMs: clock(),
        expiresAtMs: historyAt + 5000, replyTo: { author: 'recipient', messageId: incomingId } });
      await tx.markDelivered(oldOutgoing, id());
    });
    const historyConsent = randomBytes(16).toString('hex');
    const cancelledConsent = randomBytes(16).toString('hex');
    const refreshedConsent = randomBytes(16).toString('hex');
    const refreshPeer = id();
    const staleReviewConsent = randomBytes(16).toString('hex');
    const pagedPeer = id();
    const pagedConsent = randomBytes(16).toString('hex');
    const redactedPagedConsent = randomBytes(16).toString('hex');
    function historyAuthority(scope) {
      const authorized = scope.peerId === peerId && [historyConsent, cancelledConsent].includes(scope.transferId) ||
        scope.peerId === pagedPeer && [pagedConsent, redactedPagedConsent].includes(scope.transferId) ||
        scope.peerId === refreshPeer && [staleReviewConsent, refreshedConsent].includes(scope.transferId);
      return authorized && scope.profileId === profile.profileId &&
        scope.rosterHead === context.rosterHead && scope.routeRevision === context.routeRevision &&
        scope.senderDeviceId === mainDevice.deviceId && scope.recipientDeviceId === ownDevice.deviceId;
    }
    const historyCapabilities = new WeakMap();
    const historyCapability = async (storage, authority, role) => {
      // Acquire a fresh native permission after reopen. Alternate review
      // scopes on the same connection all exercise the same admitted pair.
      if (!historyCapabilities.has(storage)) {
        const capability = await acquire(authority, role);
        assert(capability, `history fixture ${role} permission unavailable`);
        historyCapabilities.set(storage, capability);
      }
      return historyCapabilities.get(storage);
    };
    const createHistory = async (party, authority, role, transferId = historyConsent, selectedPeer = peerId, reviewedText,
      requireCurrent = historyAuthority) => {
      const { storage } = party;
      return createDMOwnDeviceSync({ api, storage, capability: await historyCapability(storage, authority, role), clock,
        history: { peerId: selectedPeer, transferId, requireCurrent, ...(reviewedText && { reviewedText }) } });
    };
    async function reviewText(selectedPeer, expiresAtMs, selectedKeys) {
      const result = await captureFriendsHistoryTextReview({ storage: writer.storage, profileId: profile.profileId, peerId: selectedPeer,
        expiresAtMs, requireCurrent: () => active && !signal.aborted, clock, selectedKeys });
      assert.equal(result.status, 'ready');
      return result;
    }
    const historyPublication = { operationId: randomBytes(16).toString('hex'), expiresAtMs: clock() + 15_000 };
    const { review: receiverReview, selectedKeys: reviewedKeys } = await reviewText(peerId, historyPublication.expiresAtMs);
    const senderReview = { ...receiverReview, selectedKeys: reviewedKeys };
    let historySender = await createHistory(writer, mainAuthority, 'sender', historyConsent, peerId, senderReview);
    const historyReceiver = await createHistory(replica, replicaAuthority, 'recipient', historyConsent, peerId, receiverReview);
    assert.deepEqual(await historySender.stageHistoryText({ ...historyPublication, expiresAtMs: historyPublication.expiresAtMs - 1 }),
      { status: 'unavailable' });
    assert.deepEqual(await historySender.stageHistoryText(historyPublication), { status: 'staged', revision: 1 });
    assert.deepEqual(await historySender.stageHistoryText(historyPublication), { status: 'already-staged', revision: 1 });
    await writer.storage.close();
    writer.storage = writer.open('open');
    const unreviewedSender = await createHistory(writer, mainAuthority, 'sender', historyConsent, peerId);
    const mismatchedSender = await createHistory(writer, mainAuthority, 'sender', historyConsent, peerId,
      { ...senderReview, selectedKeys: [...reviewedKeys].reverse() });
    const beforeSenderReopen = mailbox.counts();
    for (const sender of [unreviewedSender, mismatchedSender]) {
      assert.deepEqual(await sender.stageHistoryText(historyPublication), { status: 'unavailable' });
      assert.deepEqual(await sender.sendPending({ transport: await transport('sender'), signal }), { status: 'unavailable' });
    }
    assert.deepEqual(mailbox.counts(), beforeSenderReopen, 'a mismatched source review cannot submit saved ciphertext');
    historySender = await createHistory(writer, mainAuthority, 'sender', historyConsent, peerId, senderReview);
    assert.deepEqual(await historySender.stageHistoryText(historyPublication), { status: 'already-staged', revision: 1 });
    assert.deepEqual(await historySender.sendPending({ transport: await transport('sender'), signal }), { status: 'relay-accepted', revision: 1 });
    const historyReference = await mailbox.reference();
    const wrongScope = await createHistory(replica, replicaAuthority, 'recipient', randomBytes(16).toString('hex'));
    assert.deepEqual(await wrongScope.receive({ reference: historyReference, transport: await transport('recipient'), signal }), { status: 'unavailable' });
    const otherGrant = await createHistory(replica, replicaAuthority, 'recipient', cancelledConsent);
    assert.deepEqual(await otherGrant.receive({ reference: historyReference, transport: await transport('recipient'), signal }), { status: 'retry' });
    const wrongReview = { ...receiverReview, snapshotDigest: id() };
    const mismatchedReader = await createHistory(replica, replicaAuthority, 'recipient', historyConsent, peerId, wrongReview);
    const beforeWrongReview = mailbox.counts()[1];
    assert.deepEqual(await mismatchedReader.receive({ reference: historyReference, transport: await transport('recipient'), signal }), { status: 'retry' });
    const wrongCount = await createHistory(replica, replicaAuthority, 'recipient', historyConsent, peerId,
      { ...receiverReview, rowCount: receiverReview.rowCount + 1 });
    assert.deepEqual(await wrongCount.receive({ reference: historyReference, transport: await transport('recipient'), signal }), { status: 'retry' });
    assert.equal(mailbox.counts()[1], beforeWrongReview, 'an unreviewed digest or row count cannot acknowledge the first page');
    assert.equal(await replica.storage.transaction(tx => tx.readConversationTimeline({ profileId: profile.profileId, peerId, nowMs: clock() })), null);
    assert.deepEqual(await historyReceiver.receive({ reference: historyReference, transport: await transport('recipient'), signal }),
      { status: 'applied', acknowledged: true });
    await replica.storage.transaction(async tx => {
      const scope = { profileId: profile.profileId, peerId, nowMs: clock() };
      const page = await tx.readConversationTimeline(scope);
      assert.deepEqual(page.items.map(row => row.text), ['Old outgoing reply', 'Old incoming message']);
      assert(page.items.every(row => row.historyImported === true && row.sequence === null));
      assert.equal(page.items[0].replyTo.preview, 'Old incoming message');
      assert.deepEqual(await tx.listIncomingConversations({ profileId: profile.profileId }), { peers: [peerId], nextCursor: null });
      assert.deepEqual(await tx.readIncomingUnread(scope), { head: 0, readThrough: 0 });
      assert.equal(await tx.readOutgoingHistory({ ...scope, messageId: outgoingId }), null);
      assert.equal(await tx.getOutgoing(oldOutgoing), null);
    });
    const newerId = id();
    await replica.storage.transaction(async tx => {
      const scope = { profileId: profile.profileId, peerId, nowMs: clock() };
      await tx.saveIncoming({ ...oldIncoming, recipientDeviceId: replica.local.deviceId, envelopeId: id() },
        { messageId: newerId, text: 'New live message', digest: id(), receipt: Buffer.of(1) });
      const first = await tx.readConversationTimeline({ ...scope, limit: 1 });
      assert.equal(first.items[0].messageId, newerId);
      assert.equal(first.nextCursor.phase, 'chronological');
      const older = await tx.readConversationTimeline({ ...scope, cursor: first.nextCursor });
      assert.deepEqual(older.items.map(row => row.text), ['Old outgoing reply', 'Old incoming message']);
      assert.equal(older.items[0].deliveryStatus, undefined);
      const liveOnly = await tx.readConversationTimeline({ ...scope, cursor: { phase: 'timeline', before: '0000000000000002' } });
      assert.deepEqual(liveOnly.items.map(row => row.messageId), [newerId]);
      assert.equal((await tx.readConversationTimelineHead(scope)).head, 1, 'archive data must leave the old persisted live timeline intact');
    });
    const abandoned = await createHistory(writer, mainAuthority, 'sender', cancelledConsent);
    assert.deepEqual(await abandoned.stageHistoryText(historyPublication), { status: 'staged', revision: 1 });
    await writer.storage.transaction(tx => tx.removeIncomingHistory({ profileId: profile.profileId, peerId, messageId: incomingId }));
    const wireBefore = mailbox.counts();
    const activeTransport = await transport('sender');
    const unreachableTransport = { ...activeTransport, async submit(packet, guard) {
      return activeTransport.submit(packet, { ...guard, async withSend(start) {
        return guard.withSend(() => { throw new Error('deleted history reached the network handoff'); });
      } });
    } };
    assert.deepEqual(await abandoned.sendPending({ transport: unreachableTransport, signal }), { status: 'unavailable' });
    assert.deepEqual(mailbox.counts(), wireBefore);
    const refreshScope = () => ({ profileId: profile.profileId, peerId: refreshPeer, nowMs: clock() });
    const [removeId, keepId, lateId] = [id(), id(), id()];
    const addToReviewedConversation = (messageId, text) => writer.storage.transaction(tx => tx.saveIncoming(
      { ...oldIncoming, senderProfileId: refreshPeer, envelopeId: id() }, { messageId, text, digest: id(), receipt: Buffer.of(1) }));
    await addToReviewedConversation(removeId, 'Removed after review');
    await addToReviewedConversation(keepId, 'Kept after a fresh review');
    const refreshDeadline = clock() + 15_000;
    const stale = await reviewText(refreshPeer, refreshDeadline);
    const staleSender = await createHistory(writer, mainAuthority, 'sender', staleReviewConsent, refreshPeer,
      { ...stale.review, selectedKeys: stale.selectedKeys });
    await writer.storage.transaction(tx => tx.removeIncomingHistory({ ...refreshScope(), messageId: removeId }));
    const beforeChangedReview = mailbox.counts();
    assert.deepEqual(await staleSender.stageHistoryText({ operationId: randomBytes(16).toString('hex'), expiresAtMs: refreshDeadline }), { status: 'unavailable' });
    assert.deepEqual(await staleSender.sendPending({ transport: await transport('sender'), signal }), { status: 'unavailable' });
    assert.deepEqual(mailbox.counts(), beforeChangedReview);
    assert.equal(await replica.storage.transaction(tx => tx.readConversationTimeline(refreshScope())), null);
    await addToReviewedConversation(id(), 'Other saved text outside the fresh review');
    const refreshed = await reviewText(refreshPeer, refreshDeadline, ['incoming.' + keepId]);
    assert.notEqual(refreshed.review.snapshotDigest, stale.review.snapshotDigest);
    await addToReviewedConversation(lateId, 'Arrived after the fresh review');
    const freshSender = await createHistory(writer, mainAuthority, 'sender', refreshedConsent, refreshPeer,
      { ...refreshed.review, selectedKeys: refreshed.selectedKeys });
    const freshReceiver = await createHistory(replica, replicaAuthority, 'recipient', refreshedConsent, refreshPeer, refreshed.review);
    assert.deepEqual(await freshSender.stageHistoryText({ operationId: randomBytes(16).toString('hex'), expiresAtMs: refreshDeadline }),
      { status: 'staged', revision: 1 });
    assert.deepEqual(await freshSender.sendPending({ transport: await transport('sender'), signal }), { status: 'relay-accepted', revision: 1 });
    assert.deepEqual(await freshReceiver.receive({ reference: await mailbox.reference(), transport: await transport('recipient'), signal }),
      { status: 'applied', acknowledged: true });
    assert.deepEqual((await replica.storage.transaction(tx => tx.readConversationTimeline(refreshScope()))).items.map(item => item.messageId), [keepId]);
    const pagedRows = Array.from({ length: 7 }, (_, index) => ({ messageId: id(), text: `Page fixture ${index}: ` + 't'.repeat(275) }));
    const lateRows = ['Arrived after staging the first archive page', 'Arrived after the first page was accepted']
      .map(text => ({ messageId: id(), text }));
    const addHistoryRows = rows => writer.storage.transaction(async tx => {
      for (const row of rows) await tx.saveIncoming({ ...oldIncoming, senderProfileId: pagedPeer, envelopeId: id() },
        { ...row, digest: id(), receipt: Buffer.of(1) });
    });
    await addHistoryRows(pagedRows);
    let pagedWriter = await createHistory(writer, mainAuthority, 'sender', pagedConsent, pagedPeer);
    let pagedReader = await createHistory(replica, replicaAuthority, 'recipient', pagedConsent, pagedPeer);
    const pagedScope = () => ({ profileId: profile.profileId, peerId: pagedPeer, nowMs: clock() });
    const pagedExpires = clock() + 15_000;
    let progress = 0;
    for (;;) {
      const request = { operationId: randomBytes(16).toString('hex'), expiresAtMs: pagedExpires, expectedRevision: progress };
      const stage = await pagedWriter.stageHistoryText(request);
      if (stage.status === 'complete') break;
      assert(progress < 8, 'fixture must finish within eight bounded packets');
      progress++;
      assert.deepEqual(stage, { status: 'staged', revision: progress });
      if (progress === 1) await addHistoryRows([lateRows[0]]);
      assert.deepEqual(await pagedWriter.stageHistoryText(request), { status: 'already-staged', revision: progress });
      assert.deepEqual(await pagedWriter.sendPending({ transport: await transport('sender'), signal }), { status: 'relay-accepted', revision: progress });
      const pendingHistory = await mailbox.reference();
      const receivedPage = await pagedReader.receive({ reference: pendingHistory, transport: await transport('recipient'), signal });
      assert.equal(receivedPage.acknowledged, true);
      if (receivedPage.status === 'applied') {
        assert(progress > 1, 'large fixture must require multiple pages');
        continue;
      }
      assert.equal(receivedPage.status, 'page-staged');
      assert.equal(await replica.storage.transaction(tx => tx.readConversationTimeline(pagedScope())), null);
      if (progress === 1) {
        await addHistoryRows([lateRows[1]]);
        await writer.storage.close();
        await replica.storage.close();
        writer.storage = writer.open('open');
        replica.storage = replica.open('open');
        pagedWriter = await createHistory(writer, mainAuthority, 'sender', pagedConsent, pagedPeer);
        pagedReader = await createHistory(replica, replicaAuthority, 'recipient', pagedConsent, pagedPeer);
        const writerProgress = await pagedWriter.readHistoryProgress();
        assert.deepEqual(writerProgress, { status: 'progress', stagedThrough: 1, relayAcceptedThrough: 1 });
        assert.deepEqual(await pagedWriter.stageHistoryText(request), { status: 'already-staged', revision: 1 });
        assert.deepEqual(await pagedReader.readHistoryProgress(), { status: 'progress', stagedThrough: 1, complete: false });
        progress = writerProgress.relayAcceptedThrough;
        assert.deepEqual(await pagedReader.receive({ reference: pendingHistory, transport: await transport('recipient'), signal }),
          { status: 'duplicate', acknowledged: true });
      }
    }
    assert(progress > 1);
    const complete = await replica.storage.transaction(tx => tx.readConversationTimeline(pagedScope()));
    assert.deepEqual(await pagedReader.readHistoryProgress(), { status: 'progress', stagedThrough: progress, complete: true });
    assert.deepEqual(complete.items.map(item => item.messageId).sort(), pagedRows.map(row => row.messageId).sort());
    const originalText = new Map(pagedRows.map(row => [row.messageId, row.text]));
    assert(complete.items.every(item => originalText.get(item.messageId) === item.text));
    assert(complete.items.every(item => item.historyImported && item.sequence === null));
    const liveSource = await writer.storage.transaction(tx => tx.readConversationTimeline(pagedScope()));
    assert(lateRows.every(row => liveSource.items.some(item => item.messageId === row.messageId && item.text === row.text)));
    console.log('PASS complete history committed only after bounded authenticated pages and separate database reopens');
    console.log('PASS protected old history followed the same authenticated Signal lane into normal Paw timeline without delivery state');
    console.log('PASS native text archive retained the original snapshot across late source messages, restaging and reopen');

    const redactedPublication = { operationId: randomBytes(16).toString('hex'), expiresAtMs: clock() + 15_000 };
    const redactedReview = await reviewText(pagedPeer, redactedPublication.expiresAtMs);
    const redactedWriter = await createHistory(writer, mainAuthority, 'sender', redactedPagedConsent, pagedPeer,
      { ...redactedReview.review, selectedKeys: redactedReview.selectedKeys });
    const redactedReader = await createHistory(replica, replicaAuthority, 'recipient', redactedPagedConsent, pagedPeer, redactedReview.review);
    assert.deepEqual(await redactedWriter.stageHistoryText(redactedPublication), { status: 'staged', revision: 1 });
    assert.deepEqual(await redactedWriter.sendPending({ transport: await transport('sender'), signal }),
      { status: 'relay-accepted', revision: 1 });
    const firstRedactedPage = await redactedReader.receive({ reference: await mailbox.reference(),
      transport: await transport('recipient'), signal });
    assert.equal(firstRedactedPage.status, 'page-staged');
    assert.deepEqual(await redactedReader.readHistoryProgress(), { status: 'progress', stagedThrough: 1, complete: false });
    const secondPage = { ...redactedPublication, operationId: randomBytes(16).toString('hex'), expectedRevision: 1 };
    assert.deepEqual(await redactedWriter.stageHistoryText(secondPage), { status: 'staged', revision: 2 });
    await writer.storage.transaction(tx => tx.removeIncomingHistory({ ...pagedScope(), messageId: pagedRows[0].messageId }));
    assert.deepEqual(await redactedWriter.stageHistoryText(secondPage), { status: 'unavailable' });
    const beforeRedacted = mailbox.counts();
    assert.deepEqual(await redactedWriter.sendPending({ transport: await transport('sender'), signal }), { status: 'unavailable' });
    assert.deepEqual(mailbox.counts(), beforeRedacted);
    assert.deepEqual(await redactedWriter.readHistoryProgress(), { status: 'progress', stagedThrough: 2, relayAcceptedThrough: 1 });
    console.log('PASS native text archive stopped the second staged page after an original row was redacted');

    async function exerciseApprovedPagedHistory() {
      const approvedPagedPeer = id();
      const approvedPagedTransfer = randomBytes(16).toString('hex');
      const approvedPagedScope = () => ({ profileId: profile.profileId, peerId: approvedPagedPeer, nowMs: clock() });
      const approvedIncoming = { ...oldIncoming, senderProfileId: approvedPagedPeer };
      const approvedOutgoing = { ...oldOutgoing, recipientProfileId: approvedPagedPeer, envelopeId: id() };
      const approvedOutgoingId = id();
      const selectedIncoming = Array.from({ length: 9 }, (_, index) => ({
        messageId: id(), text: 'Approved history row ' + index + ': ' + 't'.repeat(275),
      }));
      const locallyDeleted = selectedIncoming[3];
      const unselected = { messageId: id(), text: 'Never selected by the sender' };
      await writer.storage.transaction(async tx => {
        for (const row of [...selectedIncoming, unselected]) {
          await tx.saveIncoming({ ...approvedIncoming, envelopeId: id() }, { ...row, digest: id(), receipt: Buffer.of(1) });
        }
        await tx.saveOutgoing(approvedOutgoing, Buffer.of(2));
        await tx.saveOutgoingHistory(approvedOutgoing, { messageId: approvedOutgoingId, text: 'Previously delivered approved outgoing',
          sentAtMs: clock(), expiresAtMs: clock() + 5_000 });
        await tx.markDelivered(approvedOutgoing, id());
      });
      const sourcePage = await writer.storage.transaction(tx => tx.readConversationTimeline({ ...approvedPagedScope(), includeReceivedAt: true }));
      const selectedKeys = ['outgoing.' + approvedOutgoingId, ...selectedIncoming.map(row => 'incoming.' + row.messageId)];
      const selection = new Set(selectedKeys);
      const chronological = row => String(row.sentAtMs ?? row.receivedAtMs ?? 0).padStart(16, '0') +
        (row.direction === 'outgoing' ? '1' : '0') + row.messageId;
      const expectedRows = sourcePage.items.filter(row => row.messageId !== locallyDeleted.messageId &&
        selection.has((row.direction ?? 'incoming') + '.' + row.messageId))
        .sort((left, right) => chronological(right).localeCompare(chronological(left)))
        .map(row => [row.messageId, row.direction ?? 'incoming', row.text]);
      assert.equal(expectedRows.length, selectedKeys.length - 1);

      const recipientPairs = new FriendsPairStore({ storage: replica.storage, localProfileId: profile.profileId });
      await replica.storage.transaction(async tx => {
        await tx.saveIncoming({ ...approvedIncoming, recipientDeviceId: replica.local.deviceId, envelopeId: id() },
          { ...locallyDeleted, digest: id(), receipt: Buffer.of(1) });
        assert.equal(await tx.removeIncomingHistory({ ...approvedPagedScope(), messageId: locallyDeleted.messageId }), true);
      });
      const targetState = () => replica.storage.transaction(async tx => {
        const scope = approvedPagedScope();
        return {
          head: await tx.readConversationTimelineHead(scope),
          unread: await tx.readIncomingUnread(scope),
          pair: await recipientPairs.readPairFromTransaction(tx, scope.profileId, scope.peerId),
        };
      });
      const targetBefore = await targetState();
      assert.equal(targetBefore.pair, null);
      async function targetOutbox() {
        const local = { localProfileId: profile.profileId, localDeviceId: replica.local.deviceId };
        return {
          pending: await replica.storage.transaction(tx => listPendingFriendsTextFromTransaction(tx, local)),
          staged: await listStagedOutgoingDMText({ storage: replica.storage, senderProfileId: local.localProfileId,
            senderDeviceId: local.localDeviceId, nowMs: clock() }),
        };
      }
      const targetOutboxBefore = await targetOutbox();
      assert.deepEqual(targetOutboxBefore, { pending: [], staged: { items: [], nextCursor: null } });
      const visibleArchive = () => replica.storage.transaction(tx => tx.readConversationTimeline(approvedPagedScope()));
      const targetVisibleBefore = (await visibleArchive())?.items ?? [];
      assert.deepEqual(targetVisibleBefore, []);

      const approvedDeadline = clock() + 15_000;
      const approved = await reviewText(approvedPagedPeer, approvedDeadline, selectedKeys);
      assert.deepEqual(approved.selectedKeys, selectedKeys);
      const recipientReview = Object.freeze({ ...approved.review });
      assert.deepEqual(Object.keys(recipientReview).sort(), ['expiresAtMs', 'rowCount', 'snapshotDigest']);
      const senderReview = Object.freeze({ ...approved.review, selectedKeys: Object.freeze([...approved.selectedKeys]) });
      const openApproval = { sender: null, recipient: null };
      // These are explicit independent fixture decisions. The disposable Relay
      // has already been seeded with both directional permissions.
      function exactApprovedScope(scope, role) {
        return active && !signal.aborted && scope.role === role && scope.peerId === approvedPagedPeer &&
          scope.transferId === approvedPagedTransfer && scope.profileId === profile.profileId &&
          scope.senderDeviceId === writer.local.deviceId && scope.recipientDeviceId === replica.local.deviceId &&
          scope.rosterHead === context.rosterHead && scope.routeRevision === context.routeRevision &&
          scope.expiresAtMs === context.expiresAtMs && Object.keys(context.route).every(field => scope.route[field] === context.route[field]);
      }
      function openApprovedHistory(role, reviewed, authorize = scope => {
        const localReview = openApproval[role];
        return exactApprovedScope(scope, role) && localReview !== null && Object.keys(localReview)
          .every(field => scope.reviewedText?.[field] === localReview[field]);
      }) {
        return createHistory(role === 'sender' ? writer : replica, role === 'sender' ? mainAuthority : replicaAuthority,
          role, approvedPagedTransfer, approvedPagedPeer, reviewed, authorize);
      }
      let unauthorizedRequests = 0;
      const countUnauthorizedRequest = () => {
        unauthorizedRequests++;
        throw new Error('an unmatched review reached the native transport handoff');
      };
      const checkNoRecipientRequests = async () => ({ ...await transport('recipient'),
        fetch: countUnauthorizedRequest, acknowledge: countUnauthorizedRequest });
      let approvedSender = await openApprovedHistory('sender', senderReview);
      let approvedRecipient = await openApprovedHistory('recipient', recipientReview);
      let revision = 0;
      let prepared;
      for (;;) {
        const request = prepared ?? {
          operationId: randomBytes(16).toString('hex'), expiresAtMs: approvedDeadline, expectedRevision: revision,
        };
        const reusingPrepared = prepared !== undefined;
        prepared = undefined;
        if (revision === 0) {
          const beforeApproval = mailbox.submits.length;
          assert.deepEqual(await approvedSender.stageHistoryText(request), { status: 'unavailable' });
          assert.deepEqual(await approvedSender.sendPending({ transport: await transport('sender'), signal }), { status: 'unavailable' });
          assert.equal(mailbox.submits.length, beforeApproval);
          openApproval.sender = { ...approved.review };
        }
        const result = await approvedSender.stageHistoryText(request);
        if (result.status === 'complete') break;
        revision++;
        assert(revision <= 8, 'reviewed archive must fit in at most eight fixture pages');
        assert.deepEqual(result, { status: reusingPrepared ? 'already-staged' : 'staged', revision });
        assert.deepEqual(await approvedSender.sendPending({ transport: await transport('sender'), signal }), { status: 'relay-accepted', revision });
        const reference = await mailbox.reference();
        if (revision === 1) {
          assert.deepEqual(await approvedRecipient.receive({ reference, transport: await checkNoRecipientRequests(), signal }),
            { status: 'unavailable' });
          assert.equal(unauthorizedRequests, 0, 'unapproved recipient neither fetches nor acknowledges');
          openApproval.recipient = { ...recipientReview };
        }
        const receivedPage = await approvedRecipient.receive({ reference, transport: await transport('recipient'), signal });
        assert.equal(receivedPage.acknowledged, true);
        if (receivedPage.status === 'applied') {
          assert(revision > 1, 'fixture must complete with more than one reviewed page');
          continue;
        }
        assert.equal(receivedPage.status, 'page-staged');
        assert.deepEqual((await visibleArchive())?.items ?? [], targetVisibleBefore);
        assert.deepEqual(await targetState(), targetBefore);
        if (revision !== 1) continue;

        prepared = { operationId: randomBytes(16).toString('hex'), expiresAtMs: approvedDeadline, expectedRevision: 1 };
        assert.deepEqual(await approvedSender.stageHistoryText(prepared), { status: 'staged', revision: 2 });
        await writer.storage.close();
        await replica.storage.close();
        writer.storage = writer.open('open');
        replica.storage = replica.open('open');
        approvedSender = await openApprovedHistory('sender', senderReview);
        approvedRecipient = await openApprovedHistory('recipient', recipientReview);
        assert.deepEqual(await approvedSender.readHistoryProgress(), { status: 'progress', stagedThrough: 2, relayAcceptedThrough: 1 });
        assert.deepEqual(await approvedRecipient.readHistoryProgress(), { status: 'progress', stagedThrough: 1, complete: false });
        // The persisted proof must reject mismatches even on an otherwise live
        // test grant. Leave the local approval gate out of these negative probes.
        const senderTransport = await transport('sender');
        const checkNoSenderHandoff = { ...senderTransport, submit(packet, guard) {
          return senderTransport.submit(packet, { ...guard, withSend: () => guard.withSend(countUnauthorizedRequest) });
        } };
        for (const review of [undefined, { ...senderReview, selectedKeys: [...selectedKeys].reverse() }]) {
          const mismatched = await openApprovedHistory('sender', review, scope => exactApprovedScope(scope, 'sender'));
          assert.deepEqual(await mismatched.stageHistoryText(prepared), { status: 'unavailable' });
          assert.deepEqual(await mismatched.sendPending({ transport: checkNoSenderHandoff, signal }), { status: 'unavailable' });
        }
        assert.equal(unauthorizedRequests, 0, 'a reopened sender must prove the exact saved selection before the wire handoff');
        const wrongReviews = [undefined, { ...recipientReview, snapshotDigest: id() },
          { ...recipientReview, rowCount: recipientReview.rowCount + 1 },
          { ...recipientReview, expiresAtMs: recipientReview.expiresAtMs - 1 }];
        for (const review of wrongReviews) {
          const mismatched = await openApprovedHistory('recipient', review, scope => exactApprovedScope(scope, 'recipient'));
          assert.deepEqual(await mismatched.receive({ reference, transport: await checkNoRecipientRequests(), signal }), { status: 'unavailable' });
        }
        assert.equal(unauthorizedRequests, 0, 'partial stored archive cannot fetch or acknowledge with an absent or altered review');
        assert.deepEqual((await visibleArchive())?.items ?? [], targetVisibleBefore);
        assert.deepEqual(await approvedRecipient.receive({ reference, transport: await transport('recipient'), signal }),
          { status: 'duplicate', acknowledged: true });
      }
      assert(revision > 1);
      assert.deepEqual(await approvedSender.readHistoryProgress(), { status: 'progress', stagedThrough: revision, relayAcceptedThrough: revision });
      assert.deepEqual(await approvedRecipient.readHistoryProgress(), { status: 'progress', stagedThrough: revision, complete: true });
      const reviewedArchive = await visibleArchive();
      assert.deepEqual(reviewedArchive.items.map(row => [row.messageId, row.direction ?? 'incoming', row.text]), expectedRows);
      assert(reviewedArchive.items.every(row => row.historyImported === true && row.sequence === null && row.deliveryStatus === undefined));
      assert.deepEqual(await targetState(), targetBefore);
      assert.deepEqual(await targetOutbox(), targetOutboxBefore);
      assert.equal(await replica.storage.transaction(tx => tx.readOutgoingHistory({ ...approvedPagedScope(), messageId: approvedOutgoingId })), null);
      console.log(`PASS complete multi-page exact reviewed text archive after both SQLCipher reopens (${revision} pages, ${reviewedArchive.items.length} visible rows)`);
    }
    await exerciseApprovedPagedHistory();

    const filePeer = id();
    const galleryArchive = process.argv.includes('--gallery-archive');
    const fileQuery = { profileId: profile.profileId, peerId: filePeer, messageId: id(), direction: 'incoming' };
    const fileAddress = { ...oldIncoming, senderProfileId: filePeer, envelopeId: id() };
    const fileBytes = galleryArchive ? Buffer.from(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aR5sAAAAASUVORK5CYII=', 'base64') : randomBytes(2300);
    const fileContext = { fileId: id(), messageId: fileQuery.messageId, originProfileId: filePeer,
      originDeviceId: fileAddress.senderDeviceId, originAuthorization: id(), peerProfileId: profile.profileId,
      plaintextBytes: fileBytes.length, ...(galleryArchive ? { kind: 'image', mediaType: 'image/png', originalName: 'история.png' }
        : { kind: 'file', mediaType: 'application/octet-stream', originalName: 'история.bin' }) };
    const fixtureSource = path.join(directory, 'archive-fixture-source');
    const fixtureSealed = path.join(directory, 'archive-fixture-sealed');
    const media = path.join(directory, 'archive-media');
    await mkdir(media);
    await writeFile(fixtureSource, fileBytes);
    const rawInput = await open(fixtureSource, 'r');
    const rawOutput = await open(fixtureSealed, 'wx');
    let fileManifest;
    try {
      const sealedFile = await sealFriendsFile(rawInput, rawOutput, { plaintextBytes: fileBytes.length, aad: friendsFileAAD(fileContext) });
      fileManifest = buildFriendsFileManifest(fileContext, sealedFile);
      sealedFile.key.fill(0);
    } finally {
      await rawOutput.close();
      await rawInput.close();
    }
    const signedManifest = sha(JSON.stringify(fileManifest));
    const caption = 'Галерея на своём устройстве';
    const group = galleryArchive ? { groupId: id(), index: 0,
      members: [{ messageId: fileQuery.messageId, manifestDigest: dmFileManifestDigest(fileManifest) },
        { messageId: id(), manifestDigest: id() }], captionDigest: dmFileCaptionDigest(caption), caption } : undefined;
    const originalFileReference = { relayId: id(), generationId: id(), objectId: id(), routeRevision: 7, expiresAtMs: clock() + 15_000 };
    const recipientAuthorization = id();
    const originalEnvelope = encodeDMFileEnvelope(fileAddress, fileManifest,
      { recipientAuthorization, reference: originalFileReference, ...(group && { group }) });
    const storedRecord = Buffer.from(JSON.stringify({ version: 1, packetDigest: id(),
      envelope: originalEnvelope.toString('base64url'), receipt: Buffer.of(1).toString('base64url') }));
    await persistReceivedFriendsFile({ directory: media, address: fileAddress, manifest: fileManifest, requireCurrent: () => active,
      async download({ consume }) { await consume(await readFile(fixtureSealed)); } });
    await writer.storage.transaction(async tx => {
      if (group) await stageDMIncomingFileGroup(tx, { address: fileAddress, messageId: fileQuery.messageId, manifestDigest: signedManifest, group });
      await tx.reserveIncomingFile(fileAddress, { messageId: fileQuery.messageId, manifestDigest: signedManifest, record: storedRecord });
      await tx.publishIncomingFileHistory(fileAddress, { messageId: fileQuery.messageId,
        manifestDigest: signedManifest, metadata: projectFileManifest(fileManifest) });
    });
    const fileSelection = { messageId: fileQuery.messageId, direction: 'incoming' };
    let previewSourceArchive;
    if (galleryArchive) {
      const { jpeg } = await import('./fixtures/dm-attachment-preview.mjs');
      const expectedPreview = { originAuthorization: fileContext.originAuthorization, recipientAuthorization,
        reference: originalFileReference };
      const previewEnvelope = encodeDMFilePreviewEnvelope(fileAddress, originalEnvelope, expectedPreview, jpeg);
      const preview = decodeDMFilePreviewEnvelope(fileAddress, previewEnvelope, expectedPreview).preview;
      assert.equal(preview.digest, sha(jpeg), 'source v5 preview must be authenticated before the archive boundary');
      assert.throws(() => decodeDMFilePreviewEnvelope({ ...fileAddress, recipientDeviceId: id() }, previewEnvelope, expectedPreview));
      assert.throws(() => decodeDMFilePreviewEnvelope(fileAddress, previewEnvelope,
        { ...expectedPreview, reference: { ...originalFileReference, generationId: id() } }));
      const previewOnly = { row: { ...fileSelection, text: fileContext.originalName, timeMs: clock() },
        manifest: fileManifest, preview };
      const rejectPreviewOnly = () => replica.storage.transaction(tx => tx.importFriendsHistoryAttachment({
        ...fileQuery, attachment: previewOnly, requireCurrent: () => true,
      }));
      await assert.rejects(rejectPreviewOnly(), /Invalid protected Friends attachment archive/);
      assert.equal(await replica.storage.transaction(tx => tx.readImportedFriendsHistoryAttachment(fileQuery)), null);
      const sourceArchive = await writer.storage.transaction(tx => captureArchivedFriendsAttachment(tx,
        fileQuery, media, clock(), () => active));
      assert.equal(sourceArchive.status, 'captured');
      previewSourceArchive = sourceArchive.attachment;
      const previewEpisode = id();
      const transfer = createOwnPreviewTransfer({ ...fileQuery, episodeId: previewEpisode,
        manifest: fileManifest, preview, sourcePacketDigest: sha(previewEnvelope),
        group, timeMs: sourceArchive.attachment.row.timeMs,
        ...(sourceArchive.attachment.row.replyTo && { replyTo: sourceArchive.attachment.row.replyTo }) });
      assert.equal(await replica.storage.transaction(tx => tx.importFriendsHistoryPreview({ ...fileQuery,
        episodeId: previewEpisode, transfer, requireCurrent: () => active })), true);
      assert.deepEqual(await replica.storage.transaction(tx => tx.readImportedFriendsHistoryPreview(fileQuery)), transfer);
      assert.equal(await replica.storage.transaction(tx => tx.readImportedFriendsHistoryAttachment(fileQuery)), null);
      await replica.storage.close();
      replica.storage = replica.open('open');
      await assert.rejects(rejectPreviewOnly(), /Invalid protected Friends attachment archive/);
      assert.deepEqual(await replica.storage.transaction(tx => tx.readImportedFriendsHistoryPreview(fileQuery)), transfer);
      assert.equal(await replica.storage.transaction(tx => tx.readImportedFriendsHistoryAttachment(fileQuery)), null);
      console.log('PASS verified v5 JPEG imports alone into SQLCipher and survives reopen; full-archive API still refuses preview-only bytes');
    }
    const corruptedAttachment = await readFile(fixtureSealed);
    corruptedAttachment[0] ^= 1;
    await assert.rejects(replica.storage.transaction(tx => tx.importFriendsHistoryAttachment({ ...fileQuery, requireCurrent: () => true,
      attachment: galleryArchive
        ? { ...previewSourceArchive, sealed: corruptedAttachment.toString('base64url') }
        : { row: { ...fileSelection, text: fileContext.originalName, timeMs: clock() },
          manifest: fileManifest, sealed: corruptedAttachment.toString('base64url') } })), { code: 'FRIENDS_FILE_INTEGRITY' });
    corruptedAttachment.fill(0);
    assert.equal(await replica.storage.transaction(tx => tx.readImportedFriendsHistoryAttachment(fileQuery)), null);
    const fileConsent = randomBytes(16).toString('hex');
    const archivedSync = async (party, authority, role, allowGallery = galleryArchive) => createDMOwnDeviceSync({ api, storage: party.storage,
      capability: await acquire(authority, role), clock,
      history: { peerId: filePeer, transferId: fileConsent, attachment: { ...fileSelection, ...(role === 'sender' && { directory: media }) },
        ...(allowGallery && { permitsGalleryArchive: scope => active && scope.attachment.gallery === true }),
        requireCurrent: scope => active && scope.profileId === profile.profileId && scope.peerId === filePeer &&
          scope.transferId === fileConsent && scope.attachment.messageId === fileQuery.messageId && scope.attachment.direction === 'incoming' } });
    let fileWriter = await archivedSync(writer, mainAuthority, 'sender');
    let fileReader = await archivedSync(replica, replicaAuthority, 'recipient');
    const fileExpires = clock() + 15_000;
    if (galleryArchive) {
      const legacyWriter = await archivedSync(writer, mainAuthority, 'sender', false);
      assert.equal((await legacyWriter.stageHistoryAttachment({ operationId: randomBytes(16).toString('hex'),
        expiresAtMs: fileExpires })).status, 'unavailable');
    }
    let fileProgress = 0;
    for (;;) {
      const stage = await fileWriter.stageHistoryAttachment({ operationId: randomBytes(16).toString('hex'),
        expiresAtMs: fileExpires, expectedRevision: fileProgress });
      if (stage.status === 'complete') break;
      assert(fileProgress < 8, 'expected a bounded streamed file');
      assert.deepEqual(stage, { status: 'staged', revision: ++fileProgress });
      assert.deepEqual(await fileWriter.sendPending({ transport: await transport('sender'), signal }),
        { status: 'relay-accepted', revision: fileProgress });
      const pendingFile = await mailbox.reference();
      const receivedFile = await fileReader.receive({ reference: pendingFile, transport: await transport('recipient'), signal });
      assert.equal(receivedFile.acknowledged, true);
      if (receivedFile.status === 'applied') continue;
      assert.equal(receivedFile.status, 'page-staged');
      assert.equal(await replica.storage.transaction(tx => tx.readImportedFriendsHistoryAttachment(fileQuery)), null);
      if (fileProgress === 1) {
        await writer.storage.close();
        await replica.storage.close();
        writer.storage = writer.open('open');
        replica.storage = replica.open('open');
        fileWriter = await archivedSync(writer, mainAuthority, 'sender');
        fileReader = await archivedSync(replica, replicaAuthority, 'recipient');
        assert.deepEqual(await fileReader.readHistoryProgress(), { status: 'progress', stagedThrough: 1, complete: false });
        assert.deepEqual(await fileReader.receive({ reference: pendingFile, transport: await transport('recipient'), signal }),
          { status: 'duplicate', acknowledged: true });
      }
    }
    assert(fileProgress > 1);
    await replica.storage.close();
    replica.storage = replica.open('open');
    await replica.storage.transaction(async tx => {
      const page = await tx.readConversationTimeline({ ...fileQuery, nowMs: clock() });
      assert.deepEqual(page.items.map(item => [item.historyImported, item.sequence, item.attachment]),
        [[true, null, projectFileManifest(fileManifest)]]);
      assert.deepEqual(page.items[0].attachmentGroup, group && projectFriendsGalleryDescriptor(group));
      // Importing a gallery can never reserve the other members for live Relay delivery.
      if (group) await verifyDMIncomingFileGroup(tx, { address: fileAddress, ...group.members[1] });
      assert.equal(await tx.readImportedFriendsHistoryAttachment({ ...fileQuery, direction: 'outgoing' }), null);
      assert.equal(await tx.readIncomingFileLocator(fileQuery), null);
    });
    const savedArchive = path.join(directory, 'archive-copy.bin');
    const archive = await replica.storage.transaction(tx => tx.readImportedFriendsHistoryAttachment(fileQuery));
    assert.deepEqual(archive.group, group);
    const sealedArchive = Buffer.from(archive.sealed, 'base64url');
    try {
      await saveReceivedFriendsFile({ directory: path.join(directory, 'replica-media-not-created'), protectedRoot: media,
        manifest: archive.manifest, sealed: sealedArchive, destination: savedArchive, requireCurrent: () => active,
        withCurrent: work => work() });
    } finally {
      sealedArchive.fill(0);
    }
    assert.deepEqual(await readFile(savedArchive), fileBytes);
    await replica.storage.transaction(async tx => {
      await tx.removeIncomingHistory(fileQuery);
      assert.equal(await tx.readImportedFriendsHistoryAttachment(fileQuery), null);
      assert.equal(await tx.importFriendsHistoryAttachment({ ...fileQuery, attachment: archive, requireCurrent: () => true }), false);
    });
    console.log('PASS archived sealed attachment resumed after separate SQLCipher reopens, exported exact verified bytes and respected tombstone');
    const beforeWrongReplay = mailbox.counts();
    for (const review of [undefined, wrongReview, { ...receiverReview, rowCount: receiverReview.rowCount + 1 }]) {
      const reopened = await createHistory(replica, replicaAuthority, 'recipient', historyConsent, peerId, review);
      assert.deepEqual(await reopened.receive({ reference: historyReference, transport: await transport('recipient'), signal }), { status: 'unavailable' });
    }
    assert.deepEqual(mailbox.counts(), beforeWrongReplay, 'stored receipt authenticates only the reviewed snapshot after reopen');
    const reopenedHistoryReceiver = await createHistory(replica, replicaAuthority, 'recipient', historyConsent, peerId, receiverReview);
    assert.deepEqual(await reopenedHistoryReceiver.receive({ reference: historyReference, transport: await transport('recipient'), signal }),
      { status: 'duplicate', acknowledged: true });
    console.log('PASS native archive verifies reviewed selection before stage, handoff, final import and saved replay');
    receiver = createDMOwnDeviceSync({ api, storage: replica.storage, clock,
      capability: await historyCapability(replica.storage, replicaAuthority, 'recipient') });
    for (const party of parties) assert.notEqual(readFileSync(party.db).subarray(0, 16).toString('ascii'), 'SQLite format 3\0');
    const approvalFrame = friendsRosterWriterFrame(profile.profileKey, proof.approval);
    const authorityId = createHash('sha256').update(approvalFrame).update(Buffer.from(proof.approval.signature, 'base64url')).digest('hex');
    const updated = { revision: 2, predecessor: context.rosterHead, expiresAtMs: proof.record.expiresAtMs,
      devices: [{ deviceId: mainDevice.deviceId, deviceKey: mainDevice.deviceKey }] };
    updated.signature = signFrame(mainDevice.privateKey, friendsRosterRecordFrame(profile.profileKey, authorityId, updated));
    const revoked = { ...proof, record: updated };
    for (const party of parties) {
      assert.equal((await party.rosters.observe({ localProfileId: profile.profileId, pinnedRoot: profile.profileKey,
        proof: revoked, headProof: proof, nowMs: clock() })).decision, 'accepted');
    }
    assert.deepEqual(await receiver.readNickname(), { status: 'unavailable' });
    assert.equal(await acquire(mainAuthority, 'sender'), null, 'the exact old roster authorization is not renewable after peer revocation');
    active = false;
    assert.deepEqual(await receiver.readNickname(), { status: 'unavailable' });
    assert.equal(await acquire(mainAuthority, 'sender'), null);
    console.log('PASS exact same-profile own device nickname sync with native Signal, separate SQLCipher stores and a disposable scoped ' +
      (input ? 'pinned Go HTTPS Relay mailbox' : 'local mailbox'));
    if (reverseContext) console.log(`PASS joined HTTPS fixture completed with ${openedPermissions} permission and ${openedMailboxes} mailbox opens`);
  } finally {
    mailbox?.close?.();
    for (const party of parties) {
      try { await party.storage.close(); } finally { party.key.fill(0); }
    }
  }
}

async function cleanup() {
  for (const name of ['writer', 'replica', 'activity-replica']) {
    const target = path.resolve(directory, name);
    assert.equal(path.dirname(target), path.resolve(directory));
    await rm(target, { recursive: true, force: true });
  }
}

const launchedDirectly = require.main === module || (process.argv[1] && path.resolve(process.argv[1]) === __filename);
if (launchedDirectly) app.whenReady().then(exercise).finally(cleanup).then(() => app.exit(0), error => {
  console.error(error.stack);
  app.exit(1);
});

module.exports = { initializeParty, identity, directory };
