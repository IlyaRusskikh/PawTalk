'use strict';

// Windows Electron/SQLCipher qualification lane. The Go fixture supplies
// two current API 3 Community memberships, real Relay grants and an
// independently held Host disclosure head. Peer Signal fanout is a later
// gate; this fixture imports its signed candidate into protected storage.
const assert = require('node:assert/strict');
const { createHash, createPrivateKey, createPublicKey, randomBytes, sign, X509Certificate } = require('node:crypto');
const { once } = require('node:events');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const { connect } = require('node:tls');
const { app } = require('electron');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
const relationship = require('../electron/friends-relationship-proof.cjs');
const requestProof = require('../electron/friends-request-proof.cjs');
const { FriendsRelaySelections } = require('../electron/friends-relay-selections.cjs');
const { FriendsRelayAdmissions } = require('../electron/friends-relay-admissions.cjs');
const { installManuallyConfirmedCommonCommunityHostPin,
  readCommonCommunityHostPin } = require('../electron/friends-common-community-host-pin.cjs');
const { readOwnSharedCommunityIndex } = require('../electron/friends-common-community-own-index.cjs');
const { readSharedCommunityConsent } = require('../electron/friends-common-community-consent.cjs');
const { sharedCommunityConsentFrame } = require('../electron/friends-common-community-action.cjs');
const { readCurrentSharedCommunityFriendship } = require('../electron/friends-common-community-friendship.cjs');
const { readAcceptedLocalSharedCommunityAction } = require('../electron/friends-common-community-local-action.cjs');
const { storeSharedCommunityPeerCandidate } = require('../electron/friends-common-community-peer-event.cjs');
const { registerFriendsCommonCommunityStockIPC } = require('../electron/friends-common-community-stock-ipc.cjs');
const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
const { signRelayDeviceChallenge } = require('../electron/dm-relay-session.cjs');

const temporary = path.resolve(process.env.PAWTALK_TEST_COMMON_COMMUNITY_DIRECTORY);
app.setPath('userData', path.join(temporary, 'electron'));
app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');
const digest = value => createHash('sha256').update(value).digest('hex');
const key = encoded => createPrivateKey({ key: Buffer.from(encoded, 'base64'), format: 'der', type: 'pkcs8' });
const root = privateKey => createPublicKey(privateKey).export({ format: 'jwk' }).x;
const profile = value => digest(signatureFrame('pawtalk-friends-profile-id-v1', value));

async function exercise(fixture, native) {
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
	      storageKey, database, storage: new DMTransactionalState(native.open(database, storageKey, 'initialize'),
        source.friendsProfileId), handlers: new Map() };
  });
  const nowMs = clock();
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
        rosterHead: local.source.friendsRosterHead, scopes: 8, fingerprint };
      local.mailbox = await openRelayMailbox({ origin: routeOrigin, expected, signal, openTLS,
        signChallenge: fields => signRelayDeviceChallenge({ ...fields,
          deviceKey: local.friendsDevice, clock }) });
      const roster = { localDeviceId: local.source.friendsDeviceId,
        localRosterHead: local.source.friendsRosterHead, route,
        targets: [{ peerDeviceId: peer.source.friendsDeviceId,
          routeBinding: { digest: randomBytes(32).toString('hex'), sendRevision: 1, receiveRevision: 1 } }],
        requireCurrent: () => true, verifyTargets: async () => true };
      const lease = { context: { localProfileId: profileId,
        localDeviceId: local.source.friendsDeviceId, peerProfileId: peerId,
        peerDeviceId: peer.source.friendsDeviceId, pairRevision: 1,
        friendSinceMs: pair.friendSinceMs, route }, localRosterHead: roster.localRosterHead,
        routeBinding: roster.targets[0].routeBinding,
        requireCurrent: () => true, withCurrent: work => work(), mailbox: local.mailbox };
      const connection = { serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
        profileId: local.source.communityProfileId, deviceId: local.source.communityDeviceId };
      const selection = { storage: local.storage, profileId,
        localDeviceId: local.source.friendsDeviceId, signal, requireCurrent: () => true };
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
        stageSharedCommunity: async () => ({ status: 'staged' }),
        submitSharedCommunity: async () => ({ status: 'submitted' }) },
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
    // The E2EE recipient path has independent tests. Import only the exact
    // signed candidate into each protected profile to exercise the card IPC.
    for (let index = 0; index < parties.length; index++) {
      const local = parties[index], peer = parties[1 - index];
      await local.storage.transaction(tx => storeSharedCommunityPeerCandidate(tx,
        { localProfileId: local.source.friendsProfileId,
          peerProfileId: peer.source.friendsProfileId,
          peerDeviceId: peer.source.friendsDeviceId,
          relayId: scope.relayId, generationId: scope.generationId },
        { version: 1, episodeId: local.episodeId, action: peer.lastAction,
          packetDigest: randomBytes(32).toString('hex'), receivedAtMs: Date.now() }));
      const card = await local.handlers.get('friends-common-community-card')({},
        peer.source.friendsProfileId, hostBundle);
      assert.equal(card.status, 'ready');
      assert.equal(card.serverId, scope.serverId);
    }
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

app.whenReady().then(async () => {
  assert.equal(process.platform, 'win32');
  assert.equal(process.arch, 'x64');
  assert.equal(process.versions.electron, '45.2.1');
  const native = require(path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE));
  const result = await exercise(JSON.parse(readFileSync(0, 'utf8')), native);
  process.stdout.write(`${JSON.stringify(result)}\n`, () => app.exit(0));
}).catch(error => process.stderr.write(`${error.stack}\n`, () => app.exit(1)));
