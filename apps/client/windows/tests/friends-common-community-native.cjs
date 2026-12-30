'use strict';

// Windows Electron/SQLCipher qualification lane. The Go fixture supplies
// two current API 3 Community memberships, real Relay grants and an
// independently held Host disclosure head. Peer Signal fanout is a later
// gate; this fixture imports its signed candidate into protected storage.
const assert = require('node:assert/strict');
const { createHash, createPrivateKey, createPublicKey, randomBytes, sign, X509Certificate } = require('node:crypto');
const { once } = require('node:events');
const { existsSync, readFileSync, renameSync, writeFileSync } = require('node:fs');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { connect } = require('node:tls');
const { app, safeStorage } = require('electron');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
const { CredentialStore } = require('../electron/credentials.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { createFriendsNativeConsentProvider } = require('../electron/friends-native-consent-provider.cjs');
const { createNativeFriendsDirectMessaging } = require('../electron/friends-native-direct-messaging.cjs');
const { acceptedConsentBinding, trackFriendsConsentFromTransaction,
  noteFriendsDirectRouteFromTransaction } = require('../electron/friends-consent-revocations.cjs');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
const { readPrivateContactCardRoutes } = require('../electron/friends-contact-card.cjs');
const relationship = require('../electron/friends-relationship-proof.cjs');
const requestProof = require('../electron/friends-request-proof.cjs');
const { FriendsRelaySelections, readFriendsRelaySelectionFromTransaction } = require('../electron/friends-relay-selections.cjs');
const { FriendsRelayAdmissions, readCurrentFriendsRelayAdmissionFromTransaction } = require('../electron/friends-relay-admissions.cjs');
const { installManuallyConfirmedCommonCommunityHostPin,
  readCommonCommunityHostPin } = require('../electron/friends-common-community-host-pin.cjs');
const { readOwnSharedCommunityIndex } = require('../electron/friends-common-community-own-index.cjs');
const { readSharedCommunityConsent } = require('../electron/friends-common-community-consent.cjs');
const { sharedCommunityConsentFrame } = require('../electron/friends-common-community-action.cjs');
const { readCurrentSharedCommunityFriendship } = require('../electron/friends-common-community-friendship.cjs');
const { readAcceptedLocalSharedCommunityAction } = require('../electron/friends-common-community-local-action.cjs');
const { readSharedCommunityPeerCandidate } = require('../electron/friends-common-community-peer-event.cjs');
const { createSharedCommunityPeerReceiver } = require('../electron/friends-common-community-peer-receive.cjs');
const { registerFriendsCommonCommunityStockIPC } = require('../electron/friends-common-community-stock-ipc.cjs');
const { stageSharedCommunityFanout, sendSharedCommunityFanout } = require('../electron/friends-common-community-fanout.cjs');
const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
const { signRelayDeviceChallenge } = require('../electron/dm-relay-session.cjs');
const { createDMSignalBinding, provisionDMSignalIdentity, provisionDMSignalPreKeys,
  readDMLocalSignalPublicKey } = require('../electron/dm-signal-binding.cjs');

const temporary = path.resolve(process.env.PAWTALK_TEST_COMMON_COMMUNITY_DIRECTORY);
app.setPath('userData', path.join(temporary, process.env.PAWTALK_TEST_COMMON_COMMUNITY_ROLE === undefined
  ? 'electron' : 'electron-' + process.env.PAWTALK_TEST_COMMON_COMMUNITY_ROLE));
app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');
const digest = value => createHash('sha256').update(value).digest('hex');
const key = encoded => createPrivateKey({ key: Buffer.from(encoded, 'base64'), format: 'der', type: 'pkcs8' });
const root = privateKey => createPublicKey(privateKey).export({ format: 'jwk' }).x;
const profile = value => digest(signatureFrame('pawtalk-friends-profile-id-v1', value));

function nativePreKeys(api, recipient, identity, nowMs) {
  const ecKey = api.PrivateKey.generate();
  const signedKey = api.PrivateKey.generate();
  const kyberKey = api.KEMKeyPair.generate();
  const signedPublic = signedKey.getPublicKey();
  const pqPublic = kyberKey.getPublicKey();
  const signedSignature = identity.sign(signedPublic.serialize());
  const pqSignature = identity.sign(pqPublic.serialize());
  const keys = { ec: api.PreKeyRecord.new(21, ecKey.getPublicKey(), ecKey),
    signed: api.SignedPreKeyRecord.new(22, nowMs, signedPublic, signedKey, signedSignature),
    kyber: api.KyberPreKeyRecord.new(23, nowMs, kyberKey, pqSignature) };
  const bundle = api.PreKeyBundle.new(recipient.registrationId, 1, 21, ecKey.getPublicKey(),
    22, signedPublic, signedSignature, identity.getPublicKey(), 23, pqPublic, pqSignature);
  return { keys, bundle };
}

async function seedIndependentConsent({ storage, mailbox, source, peer, peerPin, consent, route,
  friendSinceMs, clock, signal }) {
  const guard = { signal, withSend(start) { signal.throwIfAborted(); start(); } };
  const reply = await mailbox.lookupDirectConsentV2({ digest: consent.digest }, guard);
  assert.equal(reply.active, true);
  const admissions = new FriendsRelayAdmissions({ storage, profileId: source.friendsProfileId, clock });
  const grant = await admissions.read({ relayId: route.relayId, deviceId: source.friendsDeviceId });
  assert.ok(grant.result);
  const job = { peerProfileId: peer.friendsProfileId,
    localDeviceId: source.friendsDeviceId, peerDeviceId: peer.friendsDeviceId,
    requestId: consent.requestId, requestDigest: randomBytes(32).toString('hex'),
    acceptanceDigest: randomBytes(32).toString('hex'),
    returnBinding: randomBytes(32).toString('hex'), pairRevision: 1,
    friendSinceMs, expiresAtMs: reply.expiresAtMs, direction: 'outgoing', route, selectionRevision: 1 };
  const localProfileId = source.friendsProfileId;
  const context = { localProfileId, ...job };
  const binding = acceptedConsentBinding(localProfileId, job);
  const nowMs = clock();
  const active = { sendRevision: reply.sendRevision, receiveRevision: reply.receiveRevision,
    observedAtMs: nowMs, expiresAtMs: reply.expiresAtMs,
    messageDeadlineMs: Math.min(reply.expiresAtMs, nowMs + reply.maxMessageTTLms),
    attachmentDeadlineMs: Math.min(reply.expiresAtMs, nowMs + reply.maxAttachmentTTLms) };
  const authority = { grantId: grant.result.grantId, grantRevision: grant.revision,
    localRosterHead: source.friendsRosterHead, peerRosterHead: peer.friendsRosterHead };
  await storage.transaction(async tx => {
    assert.equal(await trackFriendsConsentFromTransaction(tx, { localProfileId, job,
      digest: consent.digest, routeExpiresAtMs: reply.expiresAtMs, nowMs,
      direct: { context, binding, pin: peerPin, authority } }), true);
    assert.equal(await noteFriendsDirectRouteFromTransaction(tx,
      { localProfileId, digest: consent.digest, binding, ...active }), true);
  });
  return { digest: consent.digest, binding, context, ...active };
}

async function exercise(fixture, api, native) {
  const { origin, certPem, fingerprint, scope, hostPublicKey, policy, parties: sources,
    serverNowMs } = fixture;
  const clock = () => serverNowMs;
  const endpoint = new URL(origin);
  assert.equal(endpoint.protocol, 'https:');
  assert.equal(endpoint.hostname, '127.0.0.1');
  assert.equal(digest(new X509Certificate(certPem).raw), fingerprint);
  const signal = AbortSignal.timeout(45_000);
  // Keep the production route's public-origin policy while the QA dialer
  // maps that origin to the local pinned HTTPS fixture.
  const routeOrigin = 'https://relay.pawtalk.net';
  const route = { origin: routeOrigin, relayId: scope.relayId,
    generationId: scope.generationId, tlsFingerprint: fingerprint };
  const hostBundle = JSON.stringify({ version: 1, scope, publicKey: hostPublicKey,
    issuerKeyId: digest(Buffer.from(hostPublicKey, 'base64url')) });
  const parties = sources.map((source, index) => {
    const friendsRoot = key(source.friendsRootKey);
    const friendsDevice = key(source.friendsDeviceKey);
    const communityDevice = key(source.communityDeviceKey);
    const friendsRootPublic = root(friendsRoot);
    assert.equal(profile(friendsRootPublic), source.friendsProfileId);
    const storageKey = Buffer.from(source.storageKey, 'base64url');
    assert.equal(storageKey.length, 32);
    const database = path.join(temporary, `community-${index}.db`);
    return { source, friendsRoot, friendsDevice, communityDevice, friendsRootPublic,
	      localSignal: { profileId: source.friendsProfileId, deviceId: source.friendsDeviceId,
	        registrationId: 42 + index },
	      storageKey, database, storage: new DMTransactionalState(native.open(database, storageKey, 'initialize'),
        source.friendsProfileId), handlers: new Map() };
  });
  const nowMs = clock();
  const signalIdentities = parties.map(() => api.PrivateKey.generate());
  const recipientKeys = nativePreKeys(api, parties[1].localSignal, signalIdentities[1], nowMs);
  for (let index = 0; index < parties.length; index++) {
    const party = parties[index];
    await party.storage.transaction(async tx => {
      await provisionDMSignalIdentity(tx, party.localSignal, signalIdentities[index]);
      if (index === 1) await provisionDMSignalPreKeys(tx, party.localSignal, recipientKeys.keys);
    });
    party.signalPublicKey = await party.storage.transaction(tx =>
      readDMLocalSignalPublicKey(api, tx, party.localSignal));
  }
  const binding = (local, peer) => createDMSignalBinding({ api, local: local.localSignal,
    peer: { ...peer.localSignal, publicKey: api.PublicKey.deserialize(
      Buffer.from(peer.signalPublicKey, 'base64url')) } });
  const initial = { senderProfileId: parties[0].localSignal.profileId,
    senderDeviceId: parties[0].localSignal.deviceId,
    recipientProfileId: parties[1].localSignal.profileId,
    recipientDeviceId: parties[1].localSignal.deviceId,
    envelopeId: randomBytes(32).toString('hex') };
  const firstPacket = await parties[0].storage.transaction(async tx => {
    const crypto = binding(parties[0], parties[1])(tx);
    await crypto.prepareSession(recipientKeys.bundle);
    return crypto.encryptMessage(initial, Buffer.from('Community Signal setup'));
  });
  assert.equal(firstPacket[0], api.CiphertextMessageType.PreKey);
  assert.equal((await parties[1].storage.delivery(binding(parties[1], parties[0])).transaction(tx =>
    tx.decryptMessage(initial, firstPacket))).toString(), 'Community Signal setup');
  const reverse = { senderProfileId: initial.recipientProfileId,
    senderDeviceId: initial.recipientDeviceId, recipientProfileId: initial.senderProfileId,
    recipientDeviceId: initial.senderDeviceId, envelopeId: randomBytes(32).toString('hex') };
  const replyPacket = await parties[1].storage.delivery(binding(parties[1], parties[0])).transaction(tx =>
    tx.encryptMessage(reverse, Buffer.from('Community Signal reply'), { requireWhisper: true }));
  assert.equal((await parties[0].storage.delivery(binding(parties[0], parties[1])).transaction(tx =>
    tx.decryptMessage(reverse, replyPacket))).toString(), 'Community Signal reply');
  const request = { requestId: randomBytes(32).toString('hex'),
    senderProfileId: parties[0].source.friendsProfileId,
    senderRoot: parties[0].friendsRootPublic,
    recipientProfileId: parties[1].source.friendsProfileId,
    issuedAtMs: nowMs - 2000, expiresAtMs: nowMs + 60_000 };
  const requestFrame = signatureFrame('pawtalk-friends-private-request-proof-prototype-v1',
    request.requestId, request.senderProfileId, request.senderRoot,
    request.recipientProfileId, String(request.issuedAtMs), String(request.expiresAtMs));
  const signedRequest = { ...request,
    signature: sign(null, requestFrame, parties[0].friendsRoot).toString('base64url') };
  const verified = await requestProof.verifyPrivateFriendRequest({ proof: signedRequest,
    expectedSenderProfileId: request.senderProfileId,
    expectedRecipientProfileId: request.recipientProfileId,
    pinnedSenderRoot: request.senderRoot, nowMs });
  assert.equal(verified.status, 'verified');
  const prepared = requestProof.preparePrivateFriendResolution({ request: verified.request,
    kind: 'accept', actorProfileId: parties[1].source.friendsProfileId,
    actorRoot: parties[1].friendsRootPublic, issuedAtMs: nowMs - 1000 });
  const signedAcceptance = { ...prepared.proof,
    signature: sign(null, prepared.frame, parties[1].friendsRoot).toString('base64url') };

  async function openTLS(requestedOrigin, requestedPin, { signal: abort }) {
    assert.equal(requestedOrigin, routeOrigin);
    assert.equal(requestedPin, fingerprint);
    const socket = connect({ host: endpoint.hostname, port: Number(endpoint.port),
      rejectUnauthorized: false, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
      ALPNProtocols: ['http/1.1'], signal: abort });
    try {
      await once(socket, 'secureConnect', { signal: abort });
      assert.equal(socket.getProtocol(), 'TLSv1.3');
      assert.equal(digest(socket.getPeerCertificate().raw), fingerprint);
      return { socket, origin: requestedOrigin };
    } catch (error) { socket.destroy(); throw error; }
  }

  async function hostQA(action) {
    const { socket } = await openTLS(routeOrigin, fingerprint, { signal });
    const chunks = [];
    socket.on('data', part => chunks.push(part));
    try {
      const ended = once(socket, 'end', { signal });
      socket.write(`POST /qa/v38/host-${action} HTTP/1.1\r\nHost: relay.pawtalk.net\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
      await ended;
      const response = Buffer.concat(chunks).toString('ascii');
      assert.match(response, /^HTTP\/1\.1 204 No Content\r\n/);
    } finally { socket.destroy(); }
  }

  try {
    for (let index = 0; index < parties.length; index++) {
      const local = parties[index], peer = parties[1 - index];
      const profileId = local.source.friendsProfileId;
      const peerId = peer.source.friendsProfileId;
      const pair = { localProfileId: profileId, peerProfileId: peerId,
        blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: nowMs - 1000,
        friendSinceMs: nowMs - 1000,
        requests: [{ requestId: request.requestId, requestDigest: verified.request.requestDigest,
          senderProfileId: request.senderProfileId, recipientProfileId: request.recipientProfileId,
          issuedAtMs: request.issuedAtMs, expiresAtMs: request.expiresAtMs, status: 'accepted' }] };
      const pairs = new FriendsPairStore({ storage: local.storage, localProfileId: profileId });
      assert.equal(await pairs.compareAndSetPair(profileId, peerId, null,
        { peerRoot: peer.friendsRootPublic, peerTrust: 'tofu', pair }), true);
      await local.storage.transaction(async tx => {
        const evidence = { localProfileId: profileId, peerProfileId: peerId, pair, nowMs };
        assert.equal(await relationship.saveFriendsRelationshipRequestFromTransaction(tx,
          { ...evidence, proof: signedRequest }), true);
        assert.equal(await relationship.saveFriendsRelationshipAcceptanceFromTransaction(tx,
          { ...evidence, proof: signedAcceptance }), true);
        await installManuallyConfirmedCommonCommunityHostPin(tx,
          { localProfileId: profileId, scope, publicKey: hostPublicKey,
            confirmedIssuerKeyId: digest(Buffer.from(hostPublicKey, 'base64url')) });
      });
      const selections = new FriendsRelaySelections({ storage: local.storage, localProfileId: profileId });
      assert.equal((await selections.select({ localDeviceId: local.source.friendsDeviceId,
        peerProfileId: peerId, route, expectedRevision: 0, requireCurrent: () => true })).status, 'selected');
      const admissions = new FriendsRelayAdmissions({ storage: local.storage, profileId, clock: Date.now });
      assert.equal((await admissions.save({ result: { origin: routeOrigin, relayId: scope.relayId,
        generationId: scope.generationId, fingerprint, grantId: local.source.grantId,
        profileId, deviceId: local.source.friendsDeviceId,
        expiresAtMs: nowMs + 60_000 }, expectedRevision: 0,
        requireCurrent: () => true })).status, 'saved');
      local.episodeId = (await local.storage.transaction(tx => readCurrentSharedCommunityFriendship(tx,
        { storage: local.storage, localProfileId: profileId, peerProfileId: peerId,
          localRoot: local.friendsRootPublic, nowMs: clock() })))?.episodeId;
      assert.match(local.episodeId, /^[a-f0-9]{64}$/);
      const expected = { relayId: scope.relayId, generationId: scope.generationId,
        profileId, deviceId: local.source.friendsDeviceId,
        rosterHead: local.source.friendsRosterHead, scopes: 12, fingerprint };
      local.mailbox = await openRelayMailbox({ origin: routeOrigin, expected, signal, openTLS,
        signChallenge: fields => signRelayDeviceChallenge({ ...fields,
          deviceKey: local.friendsDevice, clock }) });
      local.leaseActive = true;
      const current = () => local.leaseActive && !signal.aborted;
      const verifyProtectedRoute = async tx => {
        if (!current()) return false;
        const friendship = await readCurrentSharedCommunityFriendship(tx,
          { storage: local.storage, localProfileId: profileId, peerProfileId: peerId,
            localRoot: local.friendsRootPublic, nowMs: clock() });
        const selected = await readFriendsRelaySelectionFromTransaction(tx,
          { localProfileId: profileId, localDeviceId: local.source.friendsDeviceId,
            peerProfileId: peerId });
        const admission = await readCurrentFriendsRelayAdmissionFromTransaction(tx,
          { profileId, deviceId: local.source.friendsDeviceId, route, nowMs: clock() });
        return current() && friendship?.episodeId === local.episodeId &&
          friendship.pairRevision === pair.revision &&
          selected?.route?.relayId === route.relayId &&
          selected.route.generationId === route.generationId &&
          admission?.grantId === local.source.grantId;
      };
      const roster = { localDeviceId: local.source.friendsDeviceId,
        localRosterHead: local.source.friendsRosterHead,
        rosterHead: peer.source.friendsRosterHead, route,
        targets: [{ peerDeviceId: peer.source.friendsDeviceId,
          pin: peer.signalPublicKey, expiresAtMs: nowMs + 60_000,
          routeBinding: { digest: randomBytes(32).toString('hex'), sendRevision: 1, receiveRevision: 1 } }],
        requireCurrent: current, verifyTargets: verifyProtectedRoute };
      local.roster = roster;
      const lease = { context: { localProfileId: profileId,
        localDeviceId: local.source.friendsDeviceId, peerProfileId: peerId,
        peerDeviceId: peer.source.friendsDeviceId, pairRevision: 1,
        friendSinceMs: pair.friendSinceMs, route }, localRosterHead: roster.localRosterHead,
        routeBinding: roster.targets[0].routeBinding,
        requireCurrent: current, withCurrent: work => current() ? work() : null,
        verifyPair: tx => roster.verifyTargets(tx),
        mailbox: local.mailbox };
      const connection = { serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
        profileId: local.source.communityProfileId, deviceId: local.source.communityDeviceId };
      const selection = { storage: local.storage, profileId,
        localDeviceId: local.source.friendsDeviceId, signal, requireCurrent: current };
      registerFriendsCommonCommunityStockIPC({
        ipcMain: { handle(name, work) { local.handlers.set(name, work); } },
        authorized() {}, captureForeground: () => () => true,
        captureDocument: () => () => true,
        withSelectionAccess: work => work(selection),
        identity: { get: async () => ({ profileId, profileKey: local.friendsRootPublic }) },
        devices: { signSharedCommunityConsent: async ({ action }) => {
          const frame = sharedCommunityConsentFrame(action);
          assert.ok(frame);
          local.lastAction = action;
          return sign(null, frame, local.friendsDevice).toString('base64url');
        } }, rosters: {},
        membership: { findFriendsRelayCommunity: async () => ({ serverId: scope.serverId,
          trust: { project: scope.project, cutoverDigest: scope.cutoverDigest,
            anchorDigest: randomBytes(32).toString('hex') } }),
        withCurrentFriendsRelayCommunity: (_scope, work) => work(),
        openFriendsRelayCommunity: async () => connection,
        readProtectedPolicyAttestation: async () => policy,
        signSharedCommunityConsent: async ({ action }) =>
          sign(null, sharedCommunityConsentFrame(action), local.communityDevice).toString('base64url') },
        direct: { sharedCommunityRoutes: {
          withRecipients: (_input, work) => work(roster), acquire: async () => lease },
        stageSharedCommunity: ({ store, ...input }) => stageSharedCommunityFanout({ ...input,
          api, storage: store, withTextRecipients: (_scope, work) => work(roster),
          packetTTL: 60_000, clock }),
        submitSharedCommunity: ({ store, ...input }) => sendSharedCommunityFanout({ ...input,
          api, storage: store, withTextRecipients: (_scope, work) => work(roster),
          acquireRoute: async () => lease, clock }) },
        confirm: async () => true, clock,
      });
    }
    assert.equal(parties[0].episodeId, parties[1].episodeId);
    for (let index = 0; index < parties.length; index++) {
      const local = parties[index], peer = parties[1 - index];
      const result = await local.handlers.get('friends-common-community-activate')({},
        peer.source.friendsProfileId, hostBundle);
      assert.equal(result.status, 'waiting-peer', JSON.stringify(result));
      assert.equal(local.lastAction.state, 'active');
      const accepted = await local.storage.transaction(tx => readAcceptedLocalSharedCommunityAction(tx,
        { consent: { localProfileId: local.source.friendsProfileId,
          localRoot: local.friendsRootPublic, peerProfileId: peer.source.friendsProfileId,
          peerRoot: peer.friendsRootPublic, serverId: scope.serverId,
          cutoverDigest: scope.cutoverDigest, communityProfileId: local.source.communityProfileId },
        relayId: scope.relayId, generationId: scope.generationId,
        friendsDeviceId: local.source.friendsDeviceId,
        currentEpisode: async () => local.episodeId }));
      assert.equal(accepted?.action.state, 'active');
      local.lastAction = accepted.action;
    }
    // Both signed actions now travel through the ordinary Signal fanout and
    // Relay mailbox. The receiver writes only after decrypting the exact
    // packet inside its protected Signal/SQLCipher transaction.
    for (let index = 0; index < parties.length; index++) {
      const local = parties[index], peer = parties[1 - index];
      const pending = await local.mailbox.pending();
      assert.equal(pending.items.length, 1);
      const reference = pending.items[0];
      assert.equal(reference.senderId, peer.source.friendsProfileId);
      assert.equal(reference.senderDeviceId, peer.source.friendsDeviceId);
      const { ciphertext } = await local.mailbox.fetch(reference);
      assert.equal(ciphertext[0], api.CiphertextMessageType.Whisper);
      const address = { senderProfileId: peer.source.friendsProfileId,
        senderDeviceId: peer.source.friendsDeviceId,
        recipientProfileId: local.source.friendsProfileId,
        recipientDeviceId: local.source.friendsDeviceId,
        envelopeId: reference.envelopeId };
      const receiver = createSharedCommunityPeerReceiver({ relayId: scope.relayId,
        generationId: scope.generationId, verifyPair: async () => true,
        acceptedEpisode: async () => local.episodeId,
        requireCurrent: () => true, clock });
      const packetDigest = digest(ciphertext);
      const accepted = await local.storage.delivery(binding(local, peer)).transaction(async tx => {
        const plaintext = await tx.decryptMessage(address, ciphertext, { requireExistingSession: true });
        try { return receiver.stage(tx, address, plaintext, packetDigest); }
        finally { plaintext.fill(0); }
      });
      assert.equal(accepted.kind, 'friends-shared-community-consent');
      const fetchedAgain = await local.mailbox.fetch(reference);
      assert.deepEqual(fetchedAgain.ciphertext, ciphertext);
      const retried = await local.storage.transaction(async tx => receiver.retry(tx, address,
        await receiver.readReceipt(tx, address), packetDigest));
      assert.deepEqual(retried.receipt, accepted.receipt);
      const candidate = await local.storage.transaction(tx => readSharedCommunityPeerCandidate(tx,
        { localProfileId: local.source.friendsProfileId, peerProfileId: peer.source.friendsProfileId,
          peerDeviceId: peer.source.friendsDeviceId, relayId: scope.relayId,
          generationId: scope.generationId }));
      assert.equal(candidate.action.friendsSignature, peer.lastAction.friendsSignature);
      const card = await local.handlers.get('friends-common-community-card')({},
        peer.source.friendsProfileId, hostBundle);
      assert.equal(card.status, 'ready');
      assert.equal(card.serverId, scope.serverId);
      assert.equal((await local.handlers.get('friends-common-community-card')({},
        randomBytes(32).toString('hex'), hostBundle)).status, 'unavailable');
      const currentHead = local.roster.localRosterHead;
      local.roster.localRosterHead = randomBytes(32).toString('hex');
      assert.equal((await local.handlers.get('friends-common-community-card')({},
        peer.source.friendsProfileId, hostBundle)).status, 'unavailable');
      local.roster.localRosterHead = currentHead;
      assert.equal((await local.handlers.get('friends-common-community-card')({},
        peer.source.friendsProfileId, hostBundle)).status, 'ready');
    }
    await hostQA('rollback');
    assert.equal((await parties[0].handlers.get('friends-common-community-card')({},
      parties[1].source.friendsProfileId, hostBundle)).status, 'unavailable');
    await hostQA('restore');
    assert.equal((await parties[0].handlers.get('friends-common-community-card')({},
      parties[1].source.friendsProfileId, hostBundle)).status, 'ready');
    const revoked = await parties[0].handlers.get('friends-common-community-revoke')({},
      parties[1].source.friendsProfileId, hostBundle);
    assert.equal(revoked.status, 'revoked');
    const after = await parties[1].handlers.get('friends-common-community-card')({},
      parties[0].source.friendsProfileId, hostBundle);
    assert.equal(after.status, 'unavailable');
    for (let index = 0; index < parties.length; index++) {
      const local = parties[index], peer = parties[1 - index];
      await local.storage.close();
      local.storage = new DMTransactionalState(native.open(local.database, local.storageKey, 'open'),
        local.source.friendsProfileId);
      await assert.rejects(local.storage.transaction(tx =>
        tx.getState('friends-common-community-host-pin', 'a')),
      /Invalid DM cryptographic state key/);
      const persisted = await local.storage.transaction(async tx => {
        const pin = await readCommonCommunityHostPin(tx, local.source.friendsProfileId, scope);
        const index = await readOwnSharedCommunityIndex(tx,
          { localProfileId: local.source.friendsProfileId,
            localDeviceId: local.source.friendsDeviceId,
            peerProfileId: peer.source.friendsProfileId, hostScope: scope });
        const consent = index && await readSharedCommunityConsent(tx, index.consent);
        return { pin, index, consent };
      });
      assert.equal(persisted.pin.publicKey, hostPublicKey);
      assert.equal(persisted.index.episodeId, local.episodeId);
      assert.equal(persisted.consent.state, index === 0 ? 'revoked' : 'active');
    }
    return { status: 'native-v38-host-https', profiles: parties.length, revoked: true };
  } finally {
    await Promise.allSettled(parties.map(async party => {
      await party.mailbox?.close();
      await party.storage.close();
      party.storageKey.fill(0);
    }));
  }
}

// The independent lane never opens a peer database or handles its private
// keys. Test-only files coordinate phases; the shared Community action itself
// must still cross the pinned Relay mailbox as authenticated Signal ciphertext.
async function exerciseIndependent(fixture, api, native) {
  const { role, local: source, peer, origin, certPem, fingerprint, scope,
    hostPublicKey, policy, serverNowMs } = fixture;
  assert.ok(role === 0 || role === 1);
  assert.equal(String(role), process.env.PAWTALK_TEST_COMMON_COMMUNITY_ROLE);
  const signal = AbortSignal.timeout(70_000);
  const clock = () => serverNowMs;
  const endpoint = new URL(origin);
  assert.equal(endpoint.protocol, 'https:');
  assert.equal(endpoint.hostname, '127.0.0.1');
  assert.equal(digest(new X509Certificate(certPem).raw), fingerprint);
  const routeOrigin = 'https://relay.pawtalk.net';
  const [route] = readPrivateContactCardRoutes([{ origin: routeOrigin, relayId: scope.relayId,
    generationId: scope.generationId, tlsFingerprint: fingerprint }]);
  const hostBundle = JSON.stringify({ version: 1, scope, publicKey: hostPublicKey,
    issuerKeyId: digest(Buffer.from(hostPublicKey, 'base64url')) });
  function publish(name, value) {
    const destination = path.join(temporary, `independent-v38-${name}.json`);
    const temporaryFile = `${destination}.${process.pid}.tmp`;
    writeFileSync(temporaryFile, JSON.stringify(value), { flag: 'wx' });
    renameSync(temporaryFile, destination);
  }
  async function wait(name) {
    const file = path.join(temporary, `independent-v38-${name}.json`);
    while (!existsSync(file)) {
      signal.throwIfAborted();
      await delay(25, undefined, { signal });
    }
    return JSON.parse(readFileSync(file, 'utf8'));
  }
  async function openTLS(requestedOrigin, requestedPin, { signal: abort }) {
    assert.equal(requestedOrigin, routeOrigin);
    assert.equal(requestedPin, fingerprint);
    const socket = connect({ host: endpoint.hostname, port: Number(endpoint.port),
      rejectUnauthorized: false, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
      ALPNProtocols: ['http/1.1'], signal: abort });
    try {
      await once(socket, 'secureConnect', { signal: abort });
      assert.equal(socket.getProtocol(), 'TLSv1.3');
      assert.equal(digest(socket.getPeerCertificate().raw), fingerprint);
      return { socket, origin: requestedOrigin };
    } catch (error) { socket.destroy(); throw error; }
  }
  async function hostQA(action) {
    const { socket } = await openTLS(routeOrigin, fingerprint, { signal });
    const chunks = [];
    socket.on('data', part => chunks.push(part));
    try {
      const ended = once(socket, 'end', { signal });
      socket.write(`POST /qa/v38/host-${action} HTTP/1.1\r\nHost: relay.pawtalk.net\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
      await ended;
      assert.match(Buffer.concat(chunks).toString('ascii'), /^HTTP\/1\.1 204 No Content\r\n/);
    } finally { socket.destroy(); }
  }
  const friendsRoot = key(source.friendsRootKey);
  const friendsDevice = key(source.friendsDeviceKey);
  const communityDevice = key(source.communityDeviceKey);
  const localRootPublic = root(friendsRoot);
  assert.equal(profile(localRootPublic), source.friendsProfileId);
  assert.equal(profile(peer.friendsRootPublic), peer.friendsProfileId);
  const storageKey = Buffer.from(source.storageKey, 'base64url');
  assert.equal(storageKey.length, 32);
  const database = path.join(temporary, `independent-community-${role}.db`);
  let storage = new DMTransactionalState(native.open(database, storageKey, 'initialize'), source.friendsProfileId);
  let mailbox;
  try {
    const localSignal = { profileId: source.friendsProfileId, deviceId: source.friendsDeviceId,
      registrationId: 42 + role };
    const signalIdentity = api.PrivateKey.generate();
    let prekeys;
    if (role === 1) prekeys = nativePreKeys(api, localSignal, signalIdentity, serverNowMs);
    await storage.transaction(async tx => {
      await provisionDMSignalIdentity(tx, localSignal, signalIdentity);
      if (prekeys) await provisionDMSignalPreKeys(tx, localSignal, prekeys.keys);
    });
    const localSignalPublic = await storage.transaction(tx => readDMLocalSignalPublicKey(api, tx, localSignal));
    const publicPrekeys = prekeys && {
      ec: Buffer.from(prekeys.bundle.preKeyPublic().serialize()).toString('base64url'),
      signed: Buffer.from(prekeys.bundle.signedPreKeyPublic().serialize()).toString('base64url'),
      signedSignature: Buffer.from(prekeys.bundle.signedPreKeySignature()).toString('base64url'),
      pq: Buffer.from(prekeys.bundle.kyberPreKeyPublic().serialize()).toString('base64url'),
      pqSignature: Buffer.from(prekeys.bundle.kyberPreKeySignature()).toString('base64url'),
    };
    publish(`signal-${role}`, { publicKey: localSignalPublic, registrationId: localSignal.registrationId,
      ...(publicPrekeys && { prekeys: publicPrekeys }) });
    const peerSignal = await wait(`signal-${1-role}`);
    const binding = createDMSignalBinding({ api, local: localSignal, peer: {
      profileId: peer.friendsProfileId, deviceId: peer.friendsDeviceId,
      registrationId: peerSignal.registrationId,
      publicKey: api.PublicKey.deserialize(Buffer.from(peerSignal.publicKey, 'base64url')),
    } });
    if (role === 0) {
      const keys = peerSignal.prekeys;
      assert.ok(keys);
      const pub = encoded => api.PublicKey.deserialize(Buffer.from(encoded, 'base64url'));
      const bundle = api.PreKeyBundle.new(peerSignal.registrationId, 1, 21, pub(keys.ec), 22,
        pub(keys.signed), Buffer.from(keys.signedSignature, 'base64url'), pub(peerSignal.publicKey),
        23, api.KEMPublicKey.deserialize(Buffer.from(keys.pq, 'base64url')),
        Buffer.from(keys.pqSignature, 'base64url'));
      const address = { senderProfileId: source.friendsProfileId, senderDeviceId: source.friendsDeviceId,
        recipientProfileId: peer.friendsProfileId, recipientDeviceId: peer.friendsDeviceId,
        envelopeId: randomBytes(32).toString('hex') };
      const ciphertext = await storage.transaction(async tx => {
        const crypto = binding(tx);
        await crypto.prepareSession(bundle);
        return crypto.encryptMessage(address, Buffer.from('Community Signal setup'));
      });
      assert.equal(ciphertext[0], api.CiphertextMessageType.PreKey);
      publish('signal-setup', { address, ciphertext: ciphertext.toString('base64') });
      const reply = await wait('signal-reply');
      const decoded = await storage.delivery(binding).transaction(tx => tx.decryptMessage(reply.address,
        Buffer.from(reply.ciphertext, 'base64')));
      assert.equal(decoded.toString(), 'Community Signal reply');
    } else {
      const setup = await wait('signal-setup');
      const decoded = await storage.delivery(binding).transaction(tx => tx.decryptMessage(setup.address,
        Buffer.from(setup.ciphertext, 'base64')));
      assert.equal(decoded.toString(), 'Community Signal setup');
      const address = { senderProfileId: source.friendsProfileId, senderDeviceId: source.friendsDeviceId,
        recipientProfileId: peer.friendsProfileId, recipientDeviceId: peer.friendsDeviceId,
        envelopeId: randomBytes(32).toString('hex') };
      const ciphertext = await storage.delivery(binding).transaction(tx => tx.encryptMessage(address,
        Buffer.from('Community Signal reply'), { requireWhisper: true }));
      publish('signal-reply', { address, ciphertext: ciphertext.toString('base64') });
    }
    let signedRequest;
    if (role === 0) {
      const request = { requestId: randomBytes(32).toString('hex'), senderProfileId: source.friendsProfileId,
        senderRoot: localRootPublic, recipientProfileId: peer.friendsProfileId,
        issuedAtMs: serverNowMs - 2000, expiresAtMs: serverNowMs + 60_000 };
      const frame = signatureFrame('pawtalk-friends-private-request-proof-prototype-v1',
        request.requestId, request.senderProfileId, request.senderRoot,
        request.recipientProfileId, String(request.issuedAtMs), String(request.expiresAtMs));
      signedRequest = { ...request, signature: sign(null, frame, friendsRoot).toString('base64url') };
      publish('request', signedRequest);
    } else signedRequest = await wait('request');
    const verified = await requestProof.verifyPrivateFriendRequest({ proof: signedRequest,
      expectedSenderProfileId: role === 0 ? source.friendsProfileId : peer.friendsProfileId,
      expectedRecipientProfileId: role === 0 ? peer.friendsProfileId : source.friendsProfileId,
      pinnedSenderRoot: role === 0 ? localRootPublic : peer.friendsRootPublic, nowMs: serverNowMs });
    assert.equal(verified.status, 'verified');
    let signedAcceptance;
    if (role === 1) {
      const prepared = requestProof.preparePrivateFriendResolution({ request: verified.request,
        kind: 'accept', actorProfileId: source.friendsProfileId,
        actorRoot: localRootPublic, issuedAtMs: serverNowMs - 1000 });
      assert.ok(prepared?.frame);
      signedAcceptance = { ...prepared.proof,
        signature: sign(null, prepared.frame, friendsRoot).toString('base64url') };
      publish('acceptance', signedAcceptance);
    } else signedAcceptance = await wait('acceptance');
    const pair = { localProfileId: source.friendsProfileId, peerProfileId: peer.friendsProfileId,
      blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: serverNowMs - 1000,
      friendSinceMs: serverNowMs - 1000,
      requests: [{ requestId: signedRequest.requestId, requestDigest: verified.request.requestDigest,
        senderProfileId: signedRequest.senderProfileId, recipientProfileId: signedRequest.recipientProfileId,
        issuedAtMs: signedRequest.issuedAtMs, expiresAtMs: signedRequest.expiresAtMs, status: 'accepted' }] };
    const pairs = new FriendsPairStore({ storage, localProfileId: source.friendsProfileId });
    assert.equal(await pairs.compareAndSetPair(source.friendsProfileId, peer.friendsProfileId, null,
      { peerRoot: peer.friendsRootPublic, peerTrust: 'tofu', pair }), true);
    const credentials = new CredentialStore(path.join(temporary, `independent-v38-credentials-${role}`), safeStorage);
    await credentials.save('pawtalk:friends:root:v1', Buffer.from(source.friendsRootKey, 'base64').toString('base64url'));
    await credentials.save(`pawtalk:friends:device:v1:${source.friendsProfileId}`, JSON.stringify({
      version: 1, profileId: source.friendsProfileId,
      privateKey: Buffer.from(source.friendsDeviceKey, 'base64').toString('base64url'),
    }));
    const identity = new FriendsIdentity(credentials);
    const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
    const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
    assert.equal((await rosters.observe({ localProfileId: source.friendsProfileId,
      pinnedRoot: localRootPublic, proof: fixture.localRoster, nowMs: serverNowMs })).decision, 'accepted');
    assert.equal((await rosters.observe({ localProfileId: source.friendsProfileId,
      pinnedRoot: peer.friendsRootPublic, proof: fixture.peerRoster, nowMs: serverNowMs })).decision, 'accepted');
    await storage.transaction(async tx => {
      const evidence = { localProfileId: source.friendsProfileId,
        peerProfileId: peer.friendsProfileId, pair, nowMs: serverNowMs };
      assert.equal(await relationship.saveFriendsRelationshipRequestFromTransaction(tx,
        { ...evidence, proof: signedRequest }), true);
      assert.equal(await relationship.saveFriendsRelationshipAcceptanceFromTransaction(tx,
        { ...evidence, proof: signedAcceptance }), true);
      await installManuallyConfirmedCommonCommunityHostPin(tx,
        { localProfileId: source.friendsProfileId, scope, publicKey: hostPublicKey,
          confirmedIssuerKeyId: digest(Buffer.from(hostPublicKey, 'base64url')) });
    });
    const selections = new FriendsRelaySelections({ storage, localProfileId: source.friendsProfileId });
    assert.equal((await selections.select({ localDeviceId: source.friendsDeviceId,
      peerProfileId: peer.friendsProfileId, route, expectedRevision: 0,
      requireCurrent: () => true })).status, 'selected');
    const admissions = new FriendsRelayAdmissions({ storage, profileId: source.friendsProfileId, clock: Date.now });
    assert.equal((await admissions.save({ result: { origin: routeOrigin, relayId: scope.relayId,
      generationId: scope.generationId, fingerprint, grantId: source.grantId,
      profileId: source.friendsProfileId, deviceId: source.friendsDeviceId,
      expiresAtMs: serverNowMs + 60_000 }, expectedRevision: 0,
      requireCurrent: () => true })).status, 'saved');
    const episodeId = (await storage.transaction(tx => readCurrentSharedCommunityFriendship(tx,
      { storage, localProfileId: source.friendsProfileId, peerProfileId: peer.friendsProfileId,
        localRoot: localRootPublic, nowMs: serverNowMs })))?.episodeId;
    assert.match(episodeId, /^[a-f0-9]{64}$/);
    publish(`episode-${role}`, episodeId);
    assert.equal(await wait(`episode-${1-role}`), episodeId);
    const expected = { relayId: scope.relayId, generationId: scope.generationId,
      profileId: source.friendsProfileId, deviceId: source.friendsDeviceId,
      rosterHead: source.friendsRosterHead, scopes: 12, fingerprint };
    mailbox = await openRelayMailbox({ origin: routeOrigin, expected, signal, openTLS,
      signChallenge: fields => signRelayDeviceChallenge({ ...fields,
        deviceKey: friendsDevice, clock }) });
    const snapshot = await seedIndependentConsent({ storage, mailbox, source, peer,
      peerPin: peerSignal.publicKey, consent: fixture.directConsent,
      friendSinceMs: pair.friendSinceMs, route, clock, signal });
    const consentProvider = createFriendsNativeConsentProvider({ credentials,
      friendsIdentity: identity, now: clock, openTLS, trackRevocations: true });
    const direct = createNativeFriendsDirectMessaging({ api, devices, consent: consentProvider,
      textTTL: 45_000, requireCompleteTextRoster: true, clock,
      sharedCommunity: { supportsPeer(permission) {
        return permission.localProfileId === source.friendsProfileId &&
          permission.localDeviceId === source.friendsDeviceId &&
          permission.peerProfileId === peer.friendsProfileId &&
          permission.peerDeviceId === peer.friendsDeviceId &&
          permission.consentDigest === fixture.directConsent.digest;
      } } });
    await direct.acceptedConsent.onActiveSnapshot({ snapshot, storage,
      leaseSignal: signal, requireCurrent: () => !signal.aborted });
    const rosterProbe = await direct.sharedCommunityRoutes.withRecipients({ storage,
      profileId: source.friendsProfileId, peerId: peer.friendsProfileId,
      expectedPairRevision: pair.revision, friendSinceMs: pair.friendSinceMs,
      signal, requireCurrent: () => !signal.aborted }, async scope =>
      storage.transaction(tx => scope.verifyTargets(tx)));
    assert.equal(rosterProbe, true, 'the current full roster must authorize exact V38 recipients');
    let leaseActive = true;
    const current = () => leaseActive && !signal.aborted;
    const verifyProtectedRoute = async tx => {
      if (!current()) return false;
      const friendship = await readCurrentSharedCommunityFriendship(tx,
        { storage, localProfileId: source.friendsProfileId, peerProfileId: peer.friendsProfileId,
          localRoot: localRootPublic, nowMs: clock() });
      const selected = await readFriendsRelaySelectionFromTransaction(tx,
        { localProfileId: source.friendsProfileId, localDeviceId: source.friendsDeviceId,
          peerProfileId: peer.friendsProfileId });
      const admission = await readCurrentFriendsRelayAdmissionFromTransaction(tx,
        { profileId: source.friendsProfileId, deviceId: source.friendsDeviceId,
          route, nowMs: clock() });
      return current() && friendship?.episodeId === episodeId && friendship.pairRevision === pair.revision &&
        selected?.route?.relayId === route.relayId && selected.route.generationId === route.generationId &&
        admission?.grantId === source.grantId;
    };
    const connection = { serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
      profileId: source.communityProfileId, deviceId: source.communityDeviceId };
    const selection = { storage, profileId: source.friendsProfileId,
      localDeviceId: source.friendsDeviceId, signal, requireCurrent: current };
    const handlers = new Map();
    let lastAction;
    registerFriendsCommonCommunityStockIPC({
      ipcMain: { handle(name, work) { handlers.set(name, work); } },
      authorized() {}, captureForeground: () => () => true,
      captureDocument: () => () => true, withSelectionAccess: work => work(selection),
      identity: { get: async () => ({ profileId: source.friendsProfileId, profileKey: localRootPublic }) },
      devices: { signSharedCommunityConsent: async ({ action }) => {
        const frame = sharedCommunityConsentFrame(action);
        assert.ok(frame);
        lastAction = action;
        return sign(null, frame, friendsDevice).toString('base64url');
      } }, rosters: {},
      membership: { findFriendsRelayCommunity: async () => ({ serverId: scope.serverId,
        trust: { project: scope.project, cutoverDigest: scope.cutoverDigest,
          anchorDigest: randomBytes(32).toString('hex') } }),
      withCurrentFriendsRelayCommunity: (_scope, work) => work(),
      openFriendsRelayCommunity: async () => connection,
      readProtectedPolicyAttestation: async () => policy,
      signSharedCommunityConsent: async ({ action }) =>
        sign(null, sharedCommunityConsentFrame(action), communityDevice).toString('base64url') },
      direct: { sharedCommunityRoutes: direct.sharedCommunityRoutes,
        stageSharedCommunity: ({ store, ...input }) => stageSharedCommunityFanout({ ...input,
            api, storage: store, withTextRecipients: direct.sharedCommunityRoutes.withRecipients,
            packetTTL: 60_000, clock }),
        submitSharedCommunity: ({ store, ...input }) => sendSharedCommunityFanout({ ...input,
          api, storage: store, withTextRecipients: direct.sharedCommunityRoutes.withRecipients,
          acquireRoute: direct.sharedCommunityRoutes.acquire, clock }) }, confirm: async () => true, clock,
    });
    if (role === 1) await wait('activated-0');
    const active = await handlers.get('friends-common-community-activate')({},
      peer.friendsProfileId, hostBundle);
    assert.equal(active.status, 'waiting-peer', JSON.stringify(active));
    assert.equal(lastAction?.state, 'active');
    const accepted = await storage.transaction(tx => readAcceptedLocalSharedCommunityAction(tx,
      { consent: { localProfileId: source.friendsProfileId, localRoot: localRootPublic,
        peerProfileId: peer.friendsProfileId, peerRoot: peer.friendsRootPublic,
        serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
        communityProfileId: source.communityProfileId },
      relayId: scope.relayId, generationId: scope.generationId,
      friendsDeviceId: source.friendsDeviceId,
      currentEpisode: async () => episodeId }));
    assert.equal(accepted?.action.state, 'active');
    lastAction = accepted.action;
    publish(`activated-${role}`, { action: lastAction });
    const remoteAction = (await wait(`activated-${1-role}`)).action;
    const pending = await mailbox.pending();
    assert.equal(pending.items.length, 1);
    const reference = pending.items[0];
    assert.equal(reference.senderId, peer.friendsProfileId);
    assert.equal(reference.senderDeviceId, peer.friendsDeviceId);
    const { ciphertext } = await mailbox.fetch(reference);
    assert.equal(ciphertext[0], api.CiphertextMessageType.Whisper);
    const address = { senderProfileId: peer.friendsProfileId, senderDeviceId: peer.friendsDeviceId,
      recipientProfileId: source.friendsProfileId, recipientDeviceId: source.friendsDeviceId,
      envelopeId: reference.envelopeId };
    const receiver = createSharedCommunityPeerReceiver({ relayId: scope.relayId,
      generationId: scope.generationId, verifyPair: verifyProtectedRoute,
      acceptedEpisode: async () => episodeId, requireCurrent: current, clock });
    const packetDigest = digest(ciphertext);
    const received = await storage.delivery(binding).transaction(async tx => {
      const plaintext = await tx.decryptMessage(address, ciphertext, { requireExistingSession: true });
      try { return receiver.stage(tx, address, plaintext, packetDigest); }
      finally { plaintext.fill(0); }
    });
    assert.equal(received.kind, 'friends-shared-community-consent');
    const retried = await storage.transaction(async tx => receiver.retry(tx, address,
      await receiver.readReceipt(tx, address), packetDigest));
    assert.deepEqual(retried.receipt, received.receipt);
    const candidate = await storage.transaction(tx => readSharedCommunityPeerCandidate(tx,
      { localProfileId: source.friendsProfileId, peerProfileId: peer.friendsProfileId,
        peerDeviceId: peer.friendsDeviceId, relayId: scope.relayId,
        generationId: scope.generationId }));
    assert.equal(candidate.action.friendsSignature, remoteAction.friendsSignature);
    const card = () => handlers.get('friends-common-community-card')({}, peer.friendsProfileId, hostBundle);
    assert.equal((await card()).status, 'ready');
    assert.equal((await handlers.get('friends-common-community-card')({},
      randomBytes(32).toString('hex'), hostBundle)).status, 'unavailable');
    publish(`card-${role}`, true);
    await wait(`card-${1-role}`);
    if (role === 0) { await hostQA('rollback'); publish('rolled-back', true); }
    else await wait('rolled-back');
    assert.equal((await card()).status, 'unavailable');
    publish(`observed-rollback-${role}`, true);
    await wait(`observed-rollback-${1-role}`);
    if (role === 0) { await hostQA('restore'); publish('restored', true); }
    else await wait('restored');
    assert.equal((await card()).status, 'ready');
    publish(`observed-restore-${role}`, true);
    await wait(`observed-restore-${1-role}`);
    if (role === 1) {
      assert.equal((await rosters.observe({ localProfileId: source.friendsProfileId,
        pinnedRoot: localRootPublic, proof: fixture.nextLocalRoster,
        headProof: fixture.localRoster,
        nowMs: serverNowMs })).decision, 'accepted');
      assert.equal((await card()).status, 'unavailable',
        'a newer signed local roster invalidates the previously consented V38 route');
    }
    if (role === 1) {
      const closed = { ...pair, revision: pair.revision + 1, changedAtMs: serverNowMs,
        closedThroughMs: serverNowMs, friendSinceMs: null,
        requests: pair.requests.map(request => ({ ...request, status: 'closed' })) };
      assert.equal(await pairs.compareAndSetPair(source.friendsProfileId,
        peer.friendsProfileId, { peerRoot: peer.friendsRootPublic, peerTrust: 'tofu', pair },
        { peerRoot: peer.friendsRootPublic, peerTrust: 'tofu', pair: closed }), true);
      assert.equal(await storage.transaction(tx => readCurrentSharedCommunityFriendship(tx,
        { storage, localProfileId: source.friendsProfileId, peerProfileId: peer.friendsProfileId,
          localRoot: localRootPublic, nowMs: clock() })), null,
      'closing the accepted episode must make the V38 friendship proof unavailable');
    }
    publish(`observed-episode-close-${role}`, true);
    await wait(`observed-episode-close-${1-role}`);
    if (role === 0) {
      const revoked = await handlers.get('friends-common-community-revoke')({}, peer.friendsProfileId, hostBundle);
      assert.equal(revoked.status, 'revoked');
      publish('revoked', true);
    } else await wait('revoked');
    assert.equal((await card()).status, 'unavailable');
    await storage.close();
    storage = new DMTransactionalState(native.open(database, storageKey, 'open'), source.friendsProfileId);
    const persisted = await storage.transaction(async tx => {
      const pin = await readCommonCommunityHostPin(tx, source.friendsProfileId, scope);
      const index = await readOwnSharedCommunityIndex(tx,
        { localProfileId: source.friendsProfileId, localDeviceId: source.friendsDeviceId,
          peerProfileId: peer.friendsProfileId, hostScope: scope });
      const consent = index && await readSharedCommunityConsent(tx, index.consent);
      return { pin, index, consent };
    });
    assert.equal(persisted.pin.publicKey, hostPublicKey);
    assert.equal(persisted.index.episodeId, episodeId);
    assert.equal(persisted.consent.state, role === 0 ? 'revoked' : 'active');
    leaseActive = false;
    return { status: 'independent-v38-host-https', role, pid: process.pid, revoked: true };
  } finally {
    mailbox?.close();
    await storage.close();
    storageKey.fill(0);
  }
}

app.whenReady().then(async () => {
  assert.equal(process.platform, 'win32');
  assert.equal(process.arch, 'x64');
  assert.equal(process.versions.electron, '45.2.1');
  const native = require(path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE));
  const signalPackage = path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE);
  assert.equal(JSON.parse(readFileSync(path.join(signalPackage, 'package.json'), 'utf8')).version, '0.108.7');
  const api = require(signalPackage);
  const fixture = JSON.parse(readFileSync(0, 'utf8'));
  const result = process.env.PAWTALK_TEST_COMMON_COMMUNITY_ROLE === undefined
    ? await exercise(fixture, api, native) : await exerciseIndependent(fixture, api, native);
  process.stdout.write(`${JSON.stringify(result)}\n`, () => app.exit(0));
}).catch(error => process.stderr.write(`${error.stack}\n`, () => app.exit(1)));
