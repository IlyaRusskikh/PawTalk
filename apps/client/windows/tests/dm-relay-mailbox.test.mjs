import assert from 'node:assert/strict';
import { AsyncLocalStorage } from 'node:async_hooks';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs/promises';
import https from 'node:https';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import tls from 'node:tls';
import { setTimeout as delay } from 'node:timers/promises';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import { friendsRosterRecordFrame, friendsRosterWriterFrame } from '../../../../shared/friends-device-roster.mjs';
import { signatureFrame } from '../../../../shared/framing.mjs';

const require = createRequire(import.meta.url);
const { openRelayMailbox, readAuthenticatedDirectMailboxRoute, readAuthenticatedFriendRequestRoute, readAuthenticatedFriendResolutionRoute,
  readAuthenticatedDirectMailboxStorage } =
  require('../electron/dm-relay-mailbox.cjs');
const { openOwnDeviceRelayMailbox, queryOwnDeviceRelayPermission } = require('../electron/dm-own-device-relay-mailbox.cjs');
const { readOwnDeviceSyncAuthority, issueTemporaryOwnDeviceSyncCapability } = require('../electron/friends-own-device-sync-authority.cjs');
const { temporaryOwnDeviceStateBinding } = require('../electron/dm-own-device-bootstrap.cjs');
const { probeFriendsRelayCapabilities, probeTemporaryRoomEnrollment, readTemporaryRoomEnrollmentProof } =
  require('../electron/friends-relay-capabilities.cjs');
const { acceptDMReceipt, acceptDiscoveredDMEnvelope, encodeDMReceipt, encodeDMText } = require('../electron/dm-message-delivery.cjs');
const { submitStagedRelayDMText, processRelayOutboxPage, receiveRelayDMText, receiveRelayDMReceipt, retryRelayDMReceipt, processRelayInboxPage } =
  require('../electron/dm-relay-delivery.cjs');
const { stageOutgoingDMText } = require('../electron/dm-outgoing-text.cjs');
const { createDMInteractiveOutbox } = require('../electron/dm-interactive-outgoing.cjs');
const { encodeDMInteractiveEnvelope, interactiveDeviceRef } = require('../electron/dm-interactive-envelope.cjs');
const { outgoingAcceptanceKey } = require('../electron/dm-outgoing-history.cjs');
const { submitStagedRelayDMInteractive, processRelayInteractiveOutboxPage } = require('../electron/dm-relay-interactive-outbox-worker.cjs');
const { persistFriendsSealedFile, readFriendsSealedManifestFromTransaction } = require('../electron/friends-sealed-file-store.cjs');
const { queueFriendsFileIntent, listFriendsFileIntents } = require('../electron/dm-outgoing-file-intent.cjs');
const { processFriendsFileOutboxPage } = require('../electron/dm-relay-file-intent-worker.cjs');
const { processFriendsMediaDeletions } = require('../electron/friends-media-cleanup.cjs');
const { decodeDMFileEnvelope, encodeDMFileEnvelope } = require('../electron/dm-file-envelope.cjs');
const { encodeDMFileRecoveryRequest, readDMFileRecoveryRecord } = require('../electron/dm-file-recovery-control.cjs');
const { createFirstContactResolutionTransport } = require('../electron/friends-first-contact-resolution-transport.cjs');
const { listPendingAcceptedConsentsFromTransaction } = require('../electron/friends-accepted-consent.cjs');
const { commitFirstContactResolutionPacket, encodeFirstContactResolutionPacket } = require('../electron/friends-first-contact-resolution-inbox.cjs');
const { processTemporaryFriendsConsents } = require('../electron/friends-temporary-consent-worker.cjs');
const { listTemporaryConsentsFromTransaction } = require('../electron/friends-temporary-consent.cjs');
const { stageFirstContactResolution } = require('../electron/friends-first-contact-resolution-send.cjs');
const { readFirstContactReturnFromTransaction, saveFirstContactReturnFromTransaction } = require('../electron/friends-first-contact-return.cjs');
const { stageAcceptedConsentFromTransaction } = require('../electron/friends-accepted-consent.cjs');
const { acceptedConsentBinding, processPendingAcceptedConsents } = require('../electron/friends-accepted-consent-worker.cjs');
const { readFriendsReauthPredecessorFromTransaction, readFriendsDirectRouteFromTransaction } =
  require('../electron/friends-consent-revocations.cjs');
const { issueAcceptedConsentOffer } = require('../electron/friends-accepted-consent-offer.cjs');
const { preparePrivateFriendRequest, preparePrivateFriendResolution, verifyPrivateFriendRequest } = require('../electron/friends-request-proof.cjs');
const { acceptedFriendsEpisode } = require('../electron/friends-accepted-episode.cjs');
const { stageFriendsRelationshipEvidenceFromTransaction, installVerifiedTemporarySiblingRelationship,
  saveFriendsRelationshipRequestFromTransaction, saveFriendsRelationshipAcceptanceFromTransaction } =
  require('../electron/friends-relationship-proof.cjs');
const { createNativeTemporarySiblingConsent, readNativeTemporarySiblingConsent, temporarySiblingAttemptId } =
  require('../electron/friends-native-temporary-sibling-consent.cjs');
const { createNativeTemporarySiblingReactivation } = require('../electron/friends-native-temporary-sibling-reactivation.cjs');
const { saveTemporarySiblingRouteFromTransaction, readTemporarySiblingReactivationRouteFromTransaction } =
  require('../electron/friends-temporary-sibling-route-store.cjs');
const { friendsProfileIdForRoot } = require('../electron/friends-root-public.cjs');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
const { createFriendsHistoryService } = require('../electron/friends-history-service.cjs');
const { createFriendsNativeConsentProvider } = require('../electron/friends-native-consent-provider.cjs');
const { createNativeFriendsDirectInbox } = require('../electron/friends-native-direct-inbox.cjs');
const { createTemporaryFriendsDirectInbox } = require('../electron/friends-temporary-direct-inbox.cjs');
const { createNativeTemporaryDirectRoute } = require('../electron/friends-native-temporary-direct-route.cjs');
const { saveTemporaryConsentFromTransaction } = require('../electron/friends-temporary-consent.cjs');
const { temporaryTextWireDigest } = require('../electron/dm-temporary-text-packet.cjs');
const { nativeInteractiveScope } = require('../electron/friends-native-interactive-scope.cjs');
const { DMSignalPacketRejected, provisionDMSignalIdentity } = require('../electron/dm-signal-binding.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { FriendsDeviceIdentity, friendsDeviceCredentialSlot } = require('../electron/friends-device-identity.cjs');
const { MembershipClient } = require('../electron/membership-client.cjs');
const { enrollCurrentFriendsDevice } = require('../electron/friends-native-enrollment.cjs');
const { createLocalRelayEnrollmentAdmissions } = require('../electron/friends-local-relay-admissions.cjs');
const { registerFriendsRelayEnrollmentIPC } = require('../electron/friends-relay-enrollment-ipc.cjs');
const { acquireTemporaryRoomRoute } = require('../electron/friends-local-relay-route.cjs');
const { acquireNativeTemporaryOwnDeviceRelay } = require('../electron/friends-native-temporary-own-device-relay.cjs');
const { createNativeTemporaryOwnDeviceConsentControl } = require('../electron/friends-native-temporary-own-device-consent.cjs');
const { temporaryOwnDeviceConsentOfferDigest } = require('../electron/friends-temporary-own-device-consent.cjs');
const { changeCurrentFriendsCode } = require('../electron/friends-native-friend-code.cjs');
const { createNativeFriendsTargetLookup } = require('../electron/friends-native-target-lookup.cjs');
const { FriendsRelayAdmissions } = require('../electron/friends-relay-admissions.cjs');
const { createFriendsAlternateConsentReceiver, createFriendsSiblingConsentReceiver } = require('../electron/friends-sibling-consent-receiver.cjs');
const { signFriendsSignalIdentityProof } = require('../electron/friends-signal-identity.cjs');
const { signFriendsSignalPreKeyProof } = require('../electron/friends-signal-prekey.cjs');
const { FriendsRelaySelections } = require('../electron/friends-relay-selections.cjs');
const { DMRosterReader, readSignedRosterDevice, rosterPublicationWire } = require('../electron/dm-roster-reader.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');

const hexId = digit => digit.repeat(64);
const bytes = Buffer.from([0, 0x80, 0xff, 0x0a]);
const address = { senderId: hexId('a'), senderDeviceId: hexId('b'), envelopeId: hexId('c') };
const destination = { recipientId: hexId('d'), recipientDeviceId: hexId('e'), envelopeId: address.envelopeId,
  expiresAtMs: 1_800_000_001_000, ciphertext: bytes };
const digest = createHash('sha256').update(bytes).digest('hex');
const nonce = hexId('6');
const signature = Buffer.alloc(64, 2).toString('base64url');
const token = 'ptrel1.' + Buffer.alloc(32, 7).toString('base64url');
const denied = { code: 'DM_RELAY_MAILBOX_DENIED' };
const protocol = { code: 'DM_RELAY_MAILBOX_PROTOCOL' };
const busy = { code: 'DM_RELAY_MAILBOX_BUSY' };
const closed = { code: 'DM_RELAY_MAILBOX_CLOSED' };
const invalid = { code: 'DM_RELAY_MAILBOX_INVALID' };

// An ephemeral self-signed X.509 certificate for an actual loopback TLS
// connection, using only Node's built-in crypto and no persistent key files.
function fixtureCertificate() {
  const der = (tag, ...parts) => {
    const body = Buffer.concat(parts);
    const length = body.length < 128 ? [body.length] : body.length < 256 ? [0x81, body.length]
      : [0x82, body.length >> 8, body.length & 255];
    return Buffer.concat([Buffer.from([tag, ...length]), body]);
  };
  const seq = (...parts) => der(0x30, ...parts);
  const cn = seq(der(0x31, seq(der(6, Buffer.from('550403', 'hex')), der(0x0c, Buffer.from('loopback fixture')))));
  const algorithm = seq(der(6, Buffer.from('2a8648ce3d040302', 'hex')));
  const validity = seq(der(0x18, Buffer.from('20200101000000Z')), der(0x18, Buffer.from('20990101000000Z')));
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const tbs = seq(der(0xa0, der(2, Buffer.of(2))), der(2, Buffer.of(1)), algorithm, cn, validity, cn,
    publicKey.export({ type: 'spki', format: 'der' }));
  const certificate = seq(tbs, algorithm, der(3, Buffer.of(0), sign('sha256', tbs, privateKey)));
  const lines = certificate.toString('base64').match(/.{1,64}/g).join('\n');
  return { key: privateKey.export({ type: 'pkcs8', format: 'pem' }), cert: '-----BEGIN CERTIFICATE-----\n' + lines
    + '\n-----END CERTIFICATE-----\n', fingerprint: createHash('sha256').update(certificate).digest('hex') };
}

const routeFeatures = ['mailbox', 'direct-consent-issue', 'consent-signal-identity', 'consent-prekey', 'consent-receipt'];

async function relayCapabilitiesFixture(t, version = 'TLSv1.3') {
  const { key, cert, fingerprint } = fixtureCertificate();
  const route = { origin: 'https://relay.pawtalk.net', relayId: '4'.repeat(64), generationId: '5'.repeat(64), tlsFingerprint: fingerprint };
  const response = { version: 1, relayId: route.relayId, generationId: route.generationId, features: routeFeatures };
  const requests = [];
  let configure = value => value;
  let dials = 0;
  const server = https.createServer({ key, cert, minVersion: version, maxVersion: version }, async (request, reply) => {
    const body = [];
    for await (const chunk of request) body.push(chunk);
    const observed = { method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(body).toString() };
    requests.push(observed);
    const payload = JSON.stringify(response);
    const configured = configure({ status: 200, body: payload, headers: { 'Content-Type': 'application/json' } }, observed, request.socket);
    reply.writeHead(configured.status, { 'Content-Length': Buffer.byteLength(configured.body), ...configured.headers });
    reply.end(configured.body);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  async function openTLS(origin, _fingerprint, { signal }) {
    dials++;
    const socket = tls.connect({ host: '127.0.0.1', port: server.address().port, rejectUnauthorized: false,
      minVersion: version, maxVersion: version, signal });
    try { await once(socket, 'secureConnect'); return { socket, origin }; }
    catch (error) { socket.destroy(); throw error; }
  }
  return { route, response, requests, openTLS, dials: () => dials, configure: next => { configure = next; },
    probe: overrides => probeFriendsRelayCapabilities({ route, signal: AbortSignal.timeout(6000), requireCurrent: () => true,
      openTLS, ...overrides }) };
}

test('precredential Relay capability probe sends one fixed GET over the pinned TLS socket', async t => {
  const fixture = await relayCapabilitiesFixture(t);
  fixture.configure(value => ({ ...value, headers: { ...value.headers, 'Set-Cookie': 'relay_test=unused' } }));
  const expected = { route: fixture.route, version: 1, features: routeFeatures };
  let protectedSends = 0;
  assert.deepEqual(await fixture.probe({ withSend(start) { protectedSends++; start(); } }), expected);
  assert.equal(protectedSends, 1);
  assert.deepEqual(await fixture.probe(), expected);
  assert.equal(fixture.dials(), 2);
  for (const request of fixture.requests) {
    assert.deepEqual(request, { method: 'GET', url: '/api/dm/v1/capabilities', body: '', headers: {
      accept: 'application/json', connection: 'close', host: 'relay.pawtalk.net',
    } });
  }
  assert.equal(fixture.requests.length, 2);
});

test('precredential Relay capability probe recognizes only the exact optional candidate-consent flag', async t => {
  const fixture = await relayCapabilitiesFixture(t);
  const expected = { route: fixture.route, version: 1, features: routeFeatures };
  for (const header of ['1', ['1', '1'], '2']) {
    fixture.configure(value => ({ ...value, headers: { ...value.headers, 'PawTalk-Route-Candidate-Consent': header } }));
    assert.deepEqual(await fixture.probe(), header === '1' ? { ...expected, candidateConsent: true } : expected);
  }
  assert.ok(fixture.requests.every(request => request.headers.authorization === undefined));
});

test('explicit temporary Relay capability is pinned, singleton, anonymous and separate from automatic LAN routes', async t => {
  const relay = await relayCapabilitiesFixture(t);
  const origin = 'https://192.168.10.2:7443';
  const { tlsFingerprint } = relay.route;
  const signal = AbortSignal.timeout(6000);
  const requireCurrent = () => true;
  const options = { origin, tlsFingerprint, signal, requireCurrent, openTLS: relay.openTLS };
  assert.equal(await relay.probe({ route: { ...relay.route, origin } }), null);
  assert.equal(relay.dials(), 0);
  assert.equal(await probeTemporaryRoomEnrollment({ ...options, origin: 'https://127.0.0.1:7443' }), null);
  assert.equal(await probeTemporaryRoomEnrollment({ ...options, origin: relay.route.origin }), null);
  assert.equal(relay.dials(), 0);
  assert.equal(await probeTemporaryRoomEnrollment({ ...options, tlsFingerprint: hexId('0') }), null);
  assert.equal(relay.requests.length, 0);
  for (const header of [undefined, 'volatile', ['1', '1'], '1, 1', '1']) {
    relay.configure(reply => ({ ...reply, headers: { ...reply.headers,
      ...(header === undefined ? {} : { 'PawTalk-Temporary-Room-Enrollment': header }),
      'PawTalk-Relay-Storage': 'volatile',
    } }));
    const proof = await probeTemporaryRoomEnrollment(options);
    if (header !== '1') {
      assert.equal(proof, null);
      continue;
    }
    assert.deepEqual(proof, { origin, tlsFingerprint, relayId: relay.route.relayId, generationId: relay.route.generationId });
    assert.equal(readTemporaryRoomEnrollmentProof(proof, origin, tlsFingerprint), proof);
    assert.equal(readTemporaryRoomEnrollmentProof({ ...proof }, origin, tlsFingerprint), null);
    assert.equal(readTemporaryRoomEnrollmentProof(proof, relay.route.origin, tlsFingerprint), null);
  }
  assert.equal(relay.requests.length, 5);
  for (const request of relay.requests) {
    assert.equal(request.method, 'GET');
    assert.equal(request.url, '/api/dm/v1/capabilities');
    assert.equal(request.body, '');
    assert.equal(request.headers.authorization, undefined);
    assert.equal(request.headers.cookie, undefined);
  }
});

test('pinned temporary LAN enrollment preserves exact joined scope through both signatures and TLS-bound roster publication', async t => {
  const relay = await relayCapabilitiesFixture(t);
  relay.configure(reply => ({ ...reply, headers: { ...reply.headers, 'PawTalk-Temporary-Room-Enrollment': '1' } }));
  const origin = 'https://10.12.13.14:7443';
  const { tlsFingerprint } = relay.route;
  const signal = AbortSignal.timeout(6000);
  let active = true;
  const requireCurrent = () => active;
  const temporaryRoom = await probeTemporaryRoomEnrollment({ origin, tlsFingerprint, signal, requireCurrent, openTLS: relay.openTLS });
  assert.ok(temporaryRoom);
  const credentials = new Map();
  const protectedSecrets = { async load(key) { return credentials.get(key) ?? null; }, async save(key, value) { credentials.set(key, value); } };
  const identity = new FriendsIdentity(protectedSecrets);
  const devices = new FriendsDeviceIdentity({ credentials: protectedSecrets, friendsIdentity: identity });
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(protectedSecrets));
  const { profileId, profileKey } = await identity.create();
  const nowMs = Date.now();
  const clock = () => nowMs;
  assert.equal((await identity.initializeLocalRoster({ expectedProfileId: profileId, devices, rosters, clock,
    expiresAtMs: nowMs + 30_000, writerValidUntilMs: nowMs + 60_000, requireCurrent })).status, 'ready');
  const friends = await devices.get(profileId);
  const rosterScope = { localProfileId: profileId, pinnedRoot: profileKey };
  const initialRoster = await rosters.readStoredProof({ ...rosterScope, nowMs });
  const initialHead = await rosters.readCheckpoint(rosterScope);
  const ownPeerKeys = generateKeyPairSync('ed25519');
  const ownPeerKey = ownPeerKeys.publicKey.export({ format: 'jwk' }).x;
  const ownPeerId = createHash('sha256').update(Buffer.from(ownPeerKey, 'base64url')).digest('hex');
  const writerFrame = friendsRosterWriterFrame(profileKey, initialRoster.approval);
  const writerId = createHash('sha256').update(writerFrame)
    .update(Buffer.from(initialRoster.approval.signature, 'base64url')).digest('hex');
  const { privateKey: encodedWriter } = JSON.parse(credentials.get(friendsDeviceCredentialSlot(profileId)));
  const writer = createPrivateKey({ key: Buffer.from(encodedWriter, 'base64url'), format: 'der', type: 'pkcs8' });
  const linkedRecord = { revision: 2, predecessor: initialHead.head.digest, expiresAtMs: initialRoster.record.expiresAtMs,
    devices: [...initialRoster.record.devices, { deviceId: ownPeerId, deviceKey: ownPeerKey }]
      .sort((left, right) => left.deviceId.localeCompare(right.deviceId)) };
  linkedRecord.signature = sign(null, friendsRosterRecordFrame(profileKey, writerId, linkedRecord), writer).toString('base64url');
  assert.equal((await rosters.observe({ ...rosterScope, nowMs, headProof: initialRoster,
    proof: { ...initialRoster, record: linkedRecord } })).decision, 'accepted');
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const identityKey = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
  const serverId = createHash('sha256').update(identityKey).digest('hex').slice(0, 32);
  const binding = hexId('7'), cutoverDigest = hexId('8'), anchorDigest = hexId('9');
  const name = 'Temporary Community';
  const config = { apiProtocolVersion: 3, dataSchemaVersion: 4, e2eeRequired: true, protectedVoice: true,
    serverId, binding, cutoverDigest, anchorDigest, name, identityKey: identityKey.toString('base64url'),
    identitySignature: sign(null, signatureFrame('pawtalk-server-v3', serverId, '3', '4', name,
      binding, cutoverDigest, anchorDigest, 'true', 'true'), privateKey).toString('base64url') };
  const protectedToken = Buffer.alloc(32, 7).toString('base64url');
  const paths = [];
  let intent;
  let wrongGeneration = true;
  let reuseGrant = false;
  const membership = new MembershipClient({ credentials: protectedSecrets,
    fetcher() { assert.fail('temporary enrollment must use the exact checked transport'); },
    async relayEnrollmentFetcher(url, options, guard) {
      assert.deepEqual(guard.temporaryRoom, temporaryRoom);
      assert.equal(readTemporaryRoomEnrollmentProof(guard.temporaryRoom, origin, tlsFingerprint), guard.temporaryRoom);
      assert.equal(options.pawtalkTLSFingerprint, tlsFingerprint);
      assert.equal(new URL(url).origin, origin);
      return guard.withSend(() => {
        assert.equal(guard.requireCurrent(), true);
        const path = new URL(url).pathname;
        paths.push(path);
        if (path === '/api/config') return Response.json(config);
        if (path === '/api/v3/session/challenge') return Response.json({ ...config, nonce, expiresAt: nowMs + 5000 });
        if (path === '/api/v3/session/open') return Response.json({ token: protectedToken, profileId: owner.profileId,
          deviceId: owner.deviceId, sessionId: '4'.repeat(32), expiresAt: nowMs + 5000 });
        assert.equal(options.headers.Authorization, 'Bearer ' + protectedToken);
        if (path.endsWith('/policy')) return Response.json({ relayId: temporaryRoom.relayId,
          generationId: wrongGeneration ? hexId('6') : temporaryRoom.generationId, maxIntentMs: 1000, maxGrantMs: 60000 });
        const body = JSON.parse(options.body);
        if (path.endsWith('/prepare')) {
          assert.equal(body.relayGeneration, temporaryRoom.generationId);
          assert.equal(body.friendsDeviceId, friends.deviceId);
          intent = { ...body, communityApi: 3, serverId, cutoverDigest, communityProfileId: owner.profileId,
            communityDeviceId: owner.deviceId, communitySessionId: '4'.repeat(32), nonce, expiresAt: nowMs + 1000, grantExpiresAt: nowMs + 30000 };
          return Response.json({ intent });
        }
        assert.equal(path, '/api/v3/relay/enrollment/commit');
        assert.deepEqual(body.intent, intent);
        const frame = signatureFrame('pawtalk-community-relay-enrollment-prototype-v1', '3', intent.serverId, intent.cutoverDigest,
          intent.communityProfileId, intent.communityDeviceId, intent.communitySessionId, intent.relayAudience, intent.relayGeneration,
          intent.friendsProfileId, intent.friendsDeviceId, intent.friendsRosterHead, intent.nonce, String(intent.expiresAt), String(intent.grantExpiresAt));
        const check = (signature, key) => verify(null, frame, createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: key }, format: 'jwk' }),
          Buffer.from(signature, 'base64url'));
        assert.ok(check(body.communitySignature, owner.deviceKey));
        assert.ok(check(body.friendsSignature, friends.deviceKey));
        return Response.json({ grantId: 'temporary-admission', reused: reuseGrant, expiresAtMs: intent.grantExpiresAt });
      });
    },
  });
  const owner = await membership.identity();
  const address = `pawtalk://10.12.13.14:7443/${tlsFingerprint}/v3`;
  const record = { serverId, address, name };
  credentials.set('pawtalk:memberships:v2', JSON.stringify([record]));
  assert.equal(await membership.findJoinedFriendsLocalRelayCommunity(serverId), null, 'a saved address alone supplies no protected trust');
  credentials.set('pawtalk:protected-runtime:v1:' + serverId, JSON.stringify({ serverId, cutoverDigest, anchorDigest,
    ownerProfileId: owner.profileId, ownerDeviceId: owner.deviceId }));
  const community = await membership.findJoinedFriendsLocalRelayCommunity(serverId);
  const withSend = work => membership.withCurrentFriendsLocalRelayCommunity(community, work);
  const options = { community, temporaryRoom, requireCurrent, withSend, signal, clock };
  assert.equal(await membership.openFriendsLocalRelayCommunity({ ...options, temporaryRoom: { ...temporaryRoom } }), null);
  assert.deepEqual(paths, []);
  const connection = await membership.openFriendsLocalRelayCommunity(options);
  const query = { connection, route: temporaryRoom, requireCurrent, withSend, signal, clock };
  await assert.rejects(membership.readFriendsRelayEnrollmentPolicy(query), { code: 'INVALID_API_RESPONSE' });
  wrongGeneration = false;
  const policy = await membership.readFriendsRelayEnrollmentPolicy(query);
  assert.deepEqual(policy, { maxIntentMs: 1000, maxGrantMs: 60000 });
  const storage = resolutionStorage(t, profileId);
  const admissionNamespace = 'friends-temp-relay-admission';
  const admissionKey = `${profileId}.${friends.deviceId}.${serverId}`;
  const admissions = createLocalRelayEnrollmentAdmissions({ storage, profileId, deviceId: friends.deviceId, community, route: temporaryRoom, clock, withCurrentCommunity: withSend });
  await storage.transaction(tx => tx.putState(admissionNamespace, admissionKey, Buffer.from(JSON.stringify({ version: 1, revision: 1,
    relayId: temporaryRoom.relayId, generationId: temporaryRoom.generationId, grantId: 'old-unbound', expiresAtMs: nowMs + 30_000 }))));
  assert.deepEqual(await admissions.read({ deviceId: friends.deviceId, relayId: temporaryRoom.relayId }), { revision: 1, result: null });
  const routeOptions = { serverId, profileId, deviceId: friends.deviceId, identity, devices, rosters, membership, storage,
    requireCurrent, signal, clock, openTLS: relay.openTLS };
  assert.equal(await acquireTemporaryRoomRoute(routeOptions), null, 'legacy local receipt cannot authorize a reopened route');
  const receipt = await enrollCurrentFriendsDevice({ ...query, ...policy, membership, admissions, identity, devices, rosters, profileId,
    withCurrentCommunity: withSend });
  assert.deepEqual(receipt, { grantId: 'temporary-admission', reused: false, expiresAtMs: intent.grantExpiresAt });
  assert.deepEqual(paths, ['/api/config', '/api/v3/session/challenge', '/api/v3/session/open', '/api/v3/relay/enrollment/policy',
    '/api/v3/relay/enrollment/policy', '/api/v3/relay/enrollment/prepare', '/api/v3/relay/enrollment/commit']);
  assert.equal(await membership.readFriendsRelayEnrollmentPolicy({ ...query, route: { ...temporaryRoom, generationId: hexId('c') } }), null);
  assert.equal(await membership.readFriendsRelayEnrollmentPolicy({ ...query, connection: { ...connection } }), null);
  const saved = await storage.transaction(tx => tx.getState(admissionNamespace, admissionKey));
  const { version, revision, binding: savedBinding, ...remaining } = JSON.parse(saved);
  assert.equal(version, 2);
  assert.equal(revision, 2);
  assert.match(savedBinding, /^[a-f0-9]{64}$/);
  assert.deepEqual(remaining, { relayId: temporaryRoom.relayId, generationId: temporaryRoom.generationId,
    grantId: receipt.grantId, expiresAtMs: receipt.expiresAtMs });
  const grantScope = { origin, relayId: temporaryRoom.relayId, generationId: temporaryRoom.generationId, fingerprint: tlsFingerprint,
    profileId, deviceId: friends.deviceId, grantId: receipt.grantId };
  assert.deepEqual(await storage.transaction(tx => admissions.readCurrentFromTransaction(tx, { requireCurrent, signal })),
    { result: { ...grantScope, expiresAtMs: receipt.expiresAtMs }, revision: 2 },
    'post-accept preparation reads only the exact current protected room admission');
  const lease = await admissions.acquire({ scope: grantScope, requireCurrent, signal });
  assert.equal(lease.admission.revision, 2);
  assert.equal(await lease.withCurrentGrant({ ...grantScope, fingerprint: hexId('e') }, () => assert.fail('foreign pin')), null);
  let guard;
  assert.equal(await lease.withCurrentGrant(grantScope, current => { guard = current; return current(); }), true);
  assert.equal(guard(), false);
  const clone = createLocalRelayEnrollmentAdmissions({ storage, profileId, deviceId: friends.deviceId, community,
    route: { ...temporaryRoom }, clock, withCurrentCommunity: withSend });
  assert.equal(await storage.transaction(tx => clone.readCurrentFromTransaction(tx, { requireCurrent, signal })), null,
    'an unbranded room copy cannot authorize a post-accept transport choice');
  assert.equal(await clone.acquire({ scope: grantScope, requireCurrent, signal }), null);
  assert.equal(await clone.save({ expectedRevision: 2, requireCurrent, signal,
    result: { ...grantScope, expiresAtMs: receipt.expiresAtMs + 1 } }), null);

  let publications = 0;
  let acceptPublication = false;
  relay.configure((reply, request, socket) => {
    if (request.method === 'GET') return { ...reply, headers: { ...reply.headers, 'PawTalk-Temporary-Room-Enrollment': '1' } };
    assert.equal(request.method, 'POST');
    assert.equal(request.url, '/api/dm/v1/mailbox');
    assert.equal(request.headers.authorization, undefined);
    assert.equal(request.headers.cookie, undefined);
    const { op, grantId, roster, signature } = JSON.parse(request.body);
    assert.equal(op, 'publishRoster');
    assert.equal(grantId, receipt.grantId);
    assert.equal(roster.approval.writerDevice, friends.deviceId);
    const binding = socket.exportKeyingMaterial(32, 'EXPORTER-PawTalk-Relay-Session-v1').toString('hex');
    const frame = signatureFrame('pawtalk-relay-roster-publication-v1', temporaryRoom.relayId, temporaryRoom.generationId,
      grantId, intent.friendsRosterHead, binding);
    const device = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: friends.deviceKey }, format: 'jwk' });
    assert.ok(verify(null, frame, device, Buffer.from(signature, 'base64url')));
    publications++;
    return { ...reply, body: JSON.stringify(acceptPublication ? { decision: 'unchanged', rosterHead: intent.friendsRosterHead } :
      { decision: 'quarantined' }) };
  });
  const handlers = new Map();
  registerFriendsRelayEnrollmentIPC({ ipcMain: { handle(name, handler) { handlers.set(name, handler); } },
    authorized() {}, captureForeground: () => () => {}, captureDocument: () => () => {},
    withSelectionAccess: work => work({ storage, profileId, localDeviceId: friends.deviceId, requireCurrent, signal }),
    identity, devices, rosters, membership, clock,
    probeTemporaryRoom: input => probeTemporaryRoomEnrollment({ ...input, openTLS: relay.openTLS }),
    openTemporaryRelayTLS: relay.openTLS,
    confirmTemporaryEnrollment: async details => {
      assert.deepEqual(details, { profileId, serverId, origin, tlsFingerprint });
      return true;
    },
  });
  async function applyConfirmed() {
    const preview = await handlers.get('friends-relay-local-enrollment-preview')({}, serverId);
    assert.equal(preview.status, 'ready');
    return handlers.get('friends-relay-local-enrollment-apply')({}, preview.token);
  }
  reuseGrant = true;
  assert.deepEqual(await applyConfirmed(), { status: 'roster-pending' });
  acceptPublication = true;
  assert.deepEqual(await applyConfirmed(), { status: 'already-admitted' });
  assert.equal(publications, 2);

  const dials = relay.dials();
  assert.equal(await acquireTemporaryRoomRoute({ ...routeOptions, serverId: hexId('a').slice(0, 32) }), null);
  assert.equal(await acquireTemporaryRoomRoute({ ...routeOptions, deviceId: hexId('b') }), null);
  assert.equal(relay.dials(), dials, 'unjoined room and foreign device must never dial');
  relay.configure(reply => ({ ...reply, body: JSON.stringify({ ...relay.response, generationId: hexId('e') }),
    headers: { ...reply.headers, 'PawTalk-Temporary-Room-Enrollment': '1' } }));
  assert.equal(await acquireTemporaryRoomRoute(routeOptions), null, 'restarted room cannot reuse the old grant');

  const claims = { relayId: temporaryRoom.relayId, generationId: temporaryRoom.generationId, profileId,
    deviceId: friends.deviceId, rosterHead: intent.friendsRosterHead, scopes: 1 };
  const challenge = { ...claims, runtimeId: 'b'.repeat(32), nonce, issuedMs: nowMs, expiresMs: nowMs + 5000 };
  const handshakes = [];
  const peerSecrets = new Map();
  const peerCredentials = { async load(key) { return peerSecrets.get(key) ?? null; }, async save(key, value) { peerSecrets.set(key, value); } };
  const peerIdentity = new FriendsIdentity(peerCredentials);
  const peerDevices = new FriendsDeviceIdentity({ credentials: peerCredentials, friendsIdentity: peerIdentity });
  const peerRosters = new DMRosterReader(new DMRosterCheckpointStore(peerCredentials));
  const peer = await peerIdentity.create();
  assert.equal((await peerIdentity.initializeLocalRoster({ expectedProfileId: peer.profileId, devices: peerDevices, rosters: peerRosters,
    clock, expiresAtMs: nowMs + 30_000, writerValidUntilMs: nowMs + 60_000, requireCurrent })).status, 'ready');
  const peerDevice = await peerDevices.get(peer.profileId);
  const peerRoster = rosterPublicationWire(await peerRosters.readStoredProof({ localProfileId: peer.profileId,
    pinnedRoot: peer.profileKey, deviceId: peerDevice.deviceId, nowMs }));
  const lookup = { peerProfileId: peer.profileId, peerRoot: peer.profileKey,
    friendCode: Buffer.alloc(32, 3).toString('base64url'), requestId: hexId('7') };
  const target = { peerDeviceId: peerDevice.deviceId, issuedNotBeforeMs: nowMs - 10, expiresAtMs: nowMs + 5000, roster: peerRoster, chain: [] };
  const codeId = hexId('8');
  const ownCode = { friendCode: Buffer.alloc(32, 6).toString('base64url'), expiresAtMs: nowMs + 7000 };
  const scopeBySocket = new WeakMap();
  relay.configure((reply, request, socket) => {
    if (request.method === 'GET') {
      assert.equal(request.headers.authorization, undefined);
      return { ...reply, headers: { ...reply.headers, 'PawTalk-Temporary-Room-Enrollment': '1' } };
    }
    const body = JSON.parse(request.body);
    handshakes.push(body.op);
    if (body.op === 'getFriendTarget') {
      assert.equal(scopeBySocket.get(socket), 1);
      assert.equal(request.headers.authorization, 'Bearer ' + token);
      assert.deepEqual(body, { op: 'getFriendTarget', recipientId: lookup.peerProfileId, recipientDeviceId: '',
        requestId: lookup.requestId, friendCode: lookup.friendCode, knownRevision: 0, knownHead: '' });
      return { ...reply, body: JSON.stringify(target) };
    }
    if (body.op === 'issueFriendCode' || body.op === 'revokeFriendCode') {
      assert.equal(scopeBySocket.get(socket), 2);
      assert.equal(request.headers.authorization, 'Bearer ' + token);
      assert.deepEqual(body, { op: body.op, codeId });
      return { ...reply, body: JSON.stringify(body.op === 'issueFriendCode' ? ownCode : { ok: true }) };
    }
    assert.equal(request.headers.authorization, undefined);
    if (body.op === 'begin') {
      assert.ok([1, 2].includes(body.scopes));
      assert.deepEqual(body, { op: 'begin', profileId, deviceId: friends.deviceId, rosterHead: claims.rosterHead, scopes: body.scopes });
      scopeBySocket.set(socket, body.scopes);
      return { ...reply, body: JSON.stringify({ challenge: { ...challenge, scopes: body.scopes } }) };
    }
    assert.equal(body.op, 'finish');
    assert.equal(body.nonce, nonce);
    const transcript = signatureFrame('pawtalk-relay-device-session-prototype-v1', claims.relayId, claims.generationId, challenge.runtimeId,
      profileId, friends.deviceId, claims.rosterHead, String(scopeBySocket.get(socket)), nonce, String(nowMs), String(challenge.expiresMs),
      socket.exportKeyingMaterial(32, 'EXPORTER-PawTalk-Relay-Session-v1').toString('hex'));
    const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: friends.deviceKey }, format: 'jwk' });
    assert.ok(verify(null, transcript, key, Buffer.from(body.signature, 'base64url')));
    return { ...reply, body: JSON.stringify({ credential: token }), headers: { ...reply.headers, 'PawTalk-Friend-Target': '1' } };
  });
  const routeLease = await acquireTemporaryRoomRoute(routeOptions);
  assert.ok(routeLease);
  assert.deepEqual(routeLease.scope, grantScope);
  assert.equal(routeLease.expiresAtMs, receipt.expiresAtMs);
  assert.match(routeLease.authorityId, /^[a-f0-9]{64}$/);
  const routeBinding = { endpointId: routeLease.endpointId, authorityId: routeLease.authorityId,
    relayId: temporaryRoom.relayId, generationId: temporaryRoom.generationId };
  const repeat = await acquireTemporaryRoomRoute({ ...routeOptions, expected: routeBinding });
  assert.equal(repeat.authorityId, routeLease.authorityId);
  const opaqueReturnBinding = { authorityId: routeLease.authorityId,
    relayId: temporaryRoom.relayId, generationId: temporaryRoom.generationId };
  const returnLease = await acquireTemporaryRoomRoute({ ...routeOptions, expected: opaqueReturnBinding });
  assert.equal(returnLease?.authorityId, routeLease.authorityId);
  returnLease.release();
  const beforeWrongAuthority = relay.dials();
  assert.equal(await acquireTemporaryRoomRoute({ ...routeOptions, expected: { ...opaqueReturnBinding, authorityId: hexId('a') } }), null);
  assert.equal(relay.dials(), beforeWrongAuthority, 'an unknown return authority must never probe the room');
  let localAuthority;
  assert.equal(await routeLease.withAuthority(async current => {
    localAuthority = current;
    await storage.transaction(async tx => assert.ok(await tx.getState(admissionNamespace, admissionKey)));
    return current();
  }), true);
  assert.equal(localAuthority(), false);

  const expected = { ...claims, fingerprint: tlsFingerprint };
  const unrelated = await relay.openTLS(origin, tlsFingerprint, { signal });
  assert.equal(await routeLease.signChallenge({ socket: unrelated.socket, expected, challenge }), null);
  unrelated.socket.destroy();
  const mailbox = await openRelayMailbox({ origin, expected, signal: routeLease.signal,
    openTLS: routeLease.openTLS, signChallenge: routeLease.signChallenge, withHandshakeSend: routeLease.withCurrent });
  assert.deepEqual(handshakes, ['begin', 'finish']);
  routeLease.release();
  assert.equal(routeLease.signal.aborted, true);
  assert.equal(await routeLease.withCurrent(() => assert.fail('released lease handed off')), null);
  mailbox.close();
  const resolveTarget = createNativeFriendsTargetLookup({ identity, devices, rosters, membership, clock, openTLS: relay.openTLS });
  const temporaryRoomBinding = { serverId, endpointId: repeat.endpointId, authorityId: repeat.authorityId };
  const targetOptions = { ...lookup, temporaryRoom: temporaryRoomBinding, route: repeat.route, profileId, localDeviceId: friends.deviceId,
    storage, signal, requireCurrent, requireQueueCurrent: requireCurrent,
    withCurrent: (start, withAuthority) => withAuthority(current => storage.transaction(async tx => {
      assert.ok(await tx.getState(admissionNamespace, admissionKey));
      if (current()) start();
    })),
  };
  assert.equal(await resolveTarget({ ...targetOptions, temporaryRoom: { ...temporaryRoomBinding, authorityId: hexId('a') } }), null);
  assert.deepEqual(handshakes, ['begin', 'finish']);
  const found = await resolveTarget(targetOptions);
  assert.equal(found?.peerDeviceId, peerDevice.deviceId);
  assert.equal(found.expiresAtMs, target.expiresAtMs);
  assert.deepEqual(handshakes, ['begin', 'finish', 'begin', 'finish', 'getFriendTarget']);
  assert.equal(await found.holdQueue(current => storage.transaction(async tx =>
    Boolean(await tx.getState(admissionNamespace, admissionKey)) && current())), true);
  found.release();
  assert.equal(await found.holdQueue(() => assert.fail('released lookup queued a request')), null);
  const changeCode = { profileId, route: repeat.route, temporaryLease: repeat, codeId, clock, signal, requireCurrent };
  assert.deepEqual(await changeCurrentFriendsCode({ ...changeCode, route: { ...repeat.route, generationId: hexId('d') }, operation: 'issue' }),
    { status: 'unavailable', codeId });
  assert.deepEqual(await changeCurrentFriendsCode({ ...changeCode, operation: 'issue', async finalizeIssue(issued, guard) {
    assert.equal(guard.requireCurrent(), true);
    assert.equal(guard.validUntilMs, ownCode.expiresAtMs);
    assert.ok(await storage.transaction(tx => tx.getState(admissionNamespace, admissionKey)));
    return issued;
  } }), { status: 'issued', codeId, ...ownCode });
  assert.deepEqual(await changeCurrentFriendsCode({ ...changeCode, operation: 'revoke' }), { status: 'revoked', codeId });
  assert.deepEqual(handshakes.slice(-6), ['begin', 'finish', 'issueFriendCode', 'begin', 'finish', 'revokeFriendCode']);
  const ownRoomOptions = { ...routeOptions, expected: opaqueReturnBinding, expectedRosterHead: claims.rosterHead, peerDeviceId: ownPeerId };
  const beforeOwnDevice = relay.dials();
  assert.equal(await acquireNativeTemporaryOwnDeviceRelay({ ...ownRoomOptions, peerDeviceId: peerDevice.deviceId }), null);
  assert.equal(await acquireNativeTemporaryOwnDeviceRelay({ ...ownRoomOptions, expectedRosterHead: hexId('a') }), null);
  assert.equal(await acquireNativeTemporaryOwnDeviceRelay({ ...ownRoomOptions, expected: undefined }), null);
  assert.equal(relay.dials(), beforeOwnDevice, 'foreign peer, stale roster or missing room binding never dial');
  const ownRoute = await acquireTemporaryRoomRoute({ ...ownRoomOptions, ownDevicePeerId: ownPeerId });
  assert.ok(ownRoute);
  const ownClaims = { ...expected, scopes: 32 };
  const ownChallenge = { ...challenge, scopes: 32 };
  const otherSocket = await relay.openTLS(origin, tlsFingerprint, { signal });
  assert.equal(await ownRoute.signOwnDeviceChallenge({ socket: otherSocket.socket, expected: ownClaims, challenge: ownChallenge }), null);
  otherSocket.socket.destroy();
  const ownSocket = await ownRoute.openTLS(origin, tlsFingerprint);
  assert.equal(await ownRoute.signOwnDeviceChallenge({ socket: ownSocket.socket,
    expected: { ...ownClaims, scopes: 3 }, challenge: ownChallenge }), null);
  assert.equal(await ownRoute.signOwnDeviceChallenge({ socket: ownSocket.socket,
    expected: { ...ownClaims, generationId: hexId('a') }, challenge: ownChallenge }), null);
  ownRoute.release();
  assert.equal(await ownRoute.signOwnDeviceChallenge({ socket: ownSocket.socket, expected: ownClaims, challenge: ownChallenge }), null);
  ownSocket.socket.destroy();
  const ownLookup = { rosterHead: claims.rosterHead, routeRevision: 7, expiresAtMs: nowMs + 5000,
    peerSignalProof: signFriendsSignalIdentityProof({ profileId, deviceId: ownPeerId, rosterHead: claims.rosterHead,
      signalPublicKey: Buffer.concat([Buffer.from([5]), Buffer.alloc(32, 5)]).toString('base64url'),
      devicePrivateKey: ownPeerKeys.privateKey }) };
  const { rosterHead, routeRevision, expiresAtMs } = ownLookup;
  const receiveRevision = routeRevision + 2;
  const localSignalProof = signFriendsSignalIdentityProof({ profileId, deviceId: friends.deviceId, rosterHead,
    signalPublicKey: ownLookup.peerSignalProof.signalPublicKey, devicePrivateKey: writer });
  const ciphertext = Buffer.from('synthetic own-device packet');
  const envelopeId = hexId('d');
  const preKeyFields = { relayId: temporaryRoom.relayId, generationId: temporaryRoom.generationId,
    profileId, rosterHead, expiresAtMs, classification: 'ordinary',
    registrationId: 31, signedPreKeyId: 3, ecPreKeyId: 4, pqPreKeyId: 5,
    signalPublicKey: ownLookup.peerSignalProof.signalPublicKey, signedPreKeyPublic: ownLookup.peerSignalProof.signalPublicKey,
    ecPreKeyPublic: ownLookup.peerSignalProof.signalPublicKey,
    pqPreKeyPublic: Buffer.concat([Buffer.from([8]), Buffer.alloc(1568, 4)]).toString('base64url'),
    signedPreKeySignature: Buffer.alloc(64, 2).toString('base64url'), pqPreKeySignature: Buffer.alloc(64, 3).toString('base64url') };
  const peerPreKey = signFriendsSignalPreKeyProof({ ...preKeyFields, deviceId: ownPeerId, devicePrivateKey: ownPeerKeys.privateKey });
  const localPreKey = signFriendsSignalPreKeyProof({ ...preKeyFields, deviceId: friends.deviceId, devicePrivateKey: writer });
  const ownOperations = [];
  relay.configure((reply, request, socket) => {
    if (request.method === 'GET') return { ...reply, headers: { ...reply.headers, 'PawTalk-Temporary-Room-Enrollment': '1' } };
    const body = JSON.parse(request.body);
    ownOperations.push(body.op);
    if (body.op === 'begin') {
      assert.deepEqual(body, { op: 'begin', profileId, deviceId: friends.deviceId, rosterHead: claims.rosterHead, scopes: body.scopes });
      assert.ok([16, 32].includes(body.scopes));
      scopeBySocket.set(socket, body.scopes);
      return { ...reply, body: JSON.stringify({ challenge: { ...challenge, scopes: body.scopes } }) };
    }
    const scopes = scopeBySocket.get(socket);
    if (body.op === 'finish') {
      const transcript = signatureFrame('pawtalk-relay-device-session-prototype-v1', claims.relayId, claims.generationId,
        challenge.runtimeId, profileId, friends.deviceId, claims.rosterHead, String(scopes), nonce, String(nowMs),
        String(challenge.expiresMs), socket.exportKeyingMaterial(32, 'EXPORTER-PawTalk-Relay-Session-v1').toString('hex'));
      assert.ok(verify(null, transcript, createPublicKey(writer), Buffer.from(body.signature, 'base64url')));
      return { ...reply, body: JSON.stringify({ credential: token }), headers: { ...reply.headers,
        'PawTalk-Own-Device-Sync': '1', 'PawTalk-Own-Device-PreKey': '1' } };
    }
    assert.equal(request.headers.authorization, 'Bearer ' + token);
    const senderDeviceId = scopes === 16 ? friends.deviceId : ownPeerId;
    const recipientDeviceId = scopes === 32 ? friends.deviceId : ownPeerId;
    const directionalRevision = scopes === 16 ? routeRevision : receiveRevision;
    if (body.op === 'publishOwnDeviceSyncIdentity') {
      assert.notEqual(request.headers.connection, 'close');
      assert.deepEqual(body, { op: body.op, scopes, rosterHead, signalPublicKey: localSignalProof.signalPublicKey,
        signature: localSignalProof.signature });
      return { ...reply, body: JSON.stringify({ ok: true }) };
    }
    if (body.op === 'lookupOwnDeviceSync') {
      assert.equal(request.headers.connection, 'close');
      assert.deepEqual(body, { op: body.op, scopes, senderDeviceId, recipientDeviceId });
      return { ...reply, body: JSON.stringify({ ...ownLookup, routeRevision: directionalRevision }) };
    }
    if (body.op === 'claimOwnDeviceSyncPreKey') {
      assert.equal(scopes, 16);
      assert.deepEqual(body, { op: body.op, senderDeviceId, recipientDeviceId, routeRevision, attemptId: hexId('b') });
      return { ...reply, body: JSON.stringify({ proof: peerPreKey }) };
    }
    if (body.op === 'submitOwnDeviceSync') {
      assert.equal(scopes, 16);
      assert.deepEqual(body, { op: body.op, recipientId: profileId, recipientDeviceId, envelopeId, expiresAtMs,
        ciphertext: ciphertext.toString('base64'), routeRevision });
      return { ...reply, body: JSON.stringify({ sequence: '10' }) };
    }
    assert.equal(scopes, 32);
    if (body.op === 'publishOwnDeviceSyncPreKey') {
      assert.deepEqual(body.proof, localPreKey);
      return { ...reply, body: JSON.stringify({ ok: true }) };
    }
    if (body.op === 'pendingOwnDeviceSync') {
      assert.deepEqual(body, { op: body.op, senderDeviceId, routeRevision: directionalRevision, cursor: null });
      return { ...reply, body: JSON.stringify({ items: [{ senderId: profileId, senderDeviceId, envelopeId, expiresAtMs }], nextCursor: null }) };
    }
    if (body.op === 'fetchOwnDeviceSync') {
      assert.deepEqual(body, { op: body.op, senderId: profileId, senderDeviceId, envelopeId, routeRevision: directionalRevision });
      return { ...reply, body: JSON.stringify({ ciphertext: ciphertext.toString('base64'), expiresAtMs }) };
    }
    assert.deepEqual(body, { op: 'acknowledgeOwnDeviceSync', senderId: profileId, senderDeviceId, envelopeId,
      routeRevision: directionalRevision, digest: hexId('c') });
    return { ...reply, body: JSON.stringify({ ok: true }) };
  });
  const ownLease = await acquireNativeTemporaryOwnDeviceRelay(ownRoomOptions);
  assert.ok(ownLease);
  assert.deepEqual(ownLease.temporaryRoom, { serverId, ...opaqueReturnBinding });
  assert.equal(ownLease.peerDeviceKey, ownPeerKey);
  assert.equal(ownLease.route, undefined);
  assert.deepEqual(await ownLease.queryPermission('recipient'), { ...ownLookup, routeRevision: receiveRevision });
  assert.deepEqual(await ownLease.queryPermission('sender'), ownLookup);
  assert.deepEqual(ownOperations, ['begin', 'finish', 'lookupOwnDeviceSync', 'begin', 'finish', 'lookupOwnDeviceSync']);
  const deserialize = bytes => ({ serialize: () => bytes, equals: other => bytes.equals(other.serialize()) });
  const api = { PublicKey: { deserialize }, KEMPublicKey: { deserialize }, PreKeyBundle: { new: () => 'synthetic libsignal bundle' } };
  let approved = true;
  let storedApproval = true;
  const permissionRevisions = friends.deviceId < ownPeerId
    ? [routeRevision - 1, receiveRevision - 1] : [receiveRevision - 1, routeRevision - 1];
  const approval = { profileId, deviceId: friends.deviceId, peerDeviceId: ownPeerId, rosterHead,
    permissionRevisions, permissionExpiresAtMs: expiresAtMs,
    temporaryRoom: ownLease.temporaryRoom, requireCurrent: () => approved,
    withCurrent: work => storedApproval ? work() : null };
  assert.equal(await ownLease.acquireCapability('sender', { api }), null);
  assert.equal(await ownLease.acquireCapability('sender', { api, approval: { ...approval, peerDeviceId: peerDevice.deviceId } }), null);
  assert.equal(ownOperations.length, 6);
  assert.equal(await ownLease.acquireCapability('sender', { api,
    approval: { ...approval, permissionRevisions: [...permissionRevisions].reverse() } }), null);
  assert.equal(await ownLease.acquireCapability('recipient', { api,
    approval: { ...approval, permissionExpiresAtMs: expiresAtMs + 1 } }), null);
  const send = await ownLease.acquireCapability('sender', { approval, api, localSignalProof });
  assert.deepEqual(ownOperations.slice(-4), ['begin', 'finish', 'publishOwnDeviceSyncIdentity', 'lookupOwnDeviceSync']);
  const receive = await ownLease.acquireCapability('recipient', { approval, api });
  assert.deepEqual(send.context, { profileId, senderDeviceId: friends.deviceId, recipientDeviceId: ownPeerId, rosterHead,
    temporaryRoom: { relayId: temporaryRoom.relayId, generationId: temporaryRoom.generationId }, routeRevision, expiresAtMs });
  assert.equal(receive.context.routeRevision, receiveRevision);
  const fallback = () => assert.fail('temporary mailbox must use its privately bound transport');
  await assert.rejects(() => openOwnDeviceRelayMailbox({ capability: { ...send }, signal, openTLS: fallback }),
    { code: 'DM_RELAY_MAILBOX_DENIED' });
  const outbound = await openOwnDeviceRelayMailbox({ capability: send, signal, openTLS: fallback,
    devices: { signRelayOwnDeviceChallenge: fallback } });
  const inbound = await openOwnDeviceRelayMailbox({ capability: receive, signal });
  t.after(() => { outbound.close(); inbound.close(); });
  const withSender = { withSend: start => readOwnDeviceSyncAuthority(send).withCurrent(start) };
  const withReceiver = { withSend: start => readOwnDeviceSyncAuthority(receive).withCurrent(start) };
  const packet = { address: { senderProfileId: profileId, senderDeviceId: friends.deviceId, recipientProfileId: profileId,
    recipientDeviceId: ownPeerId, envelopeId }, routeRevision, expiresAtMs };
  const beforeDeniedPacket = ownOperations.length;
  await assert.rejects(() => outbound.submit({ ...packet, ciphertext }, { withSend: start => start() }), { code: 'DM_RELAY_MAILBOX_DENIED' });
  assert.equal(ownOperations.length, beforeDeniedPacket);
  // The unprotected attempt retired the authenticated session.
  const protectedOutbound = await openOwnDeviceRelayMailbox({ capability: send, signal });
  t.after(() => protectedOutbound.close());
  assert.equal((await protectedOutbound.claimSignalPreKey(hexId('b'), withSender)).bundle, 'synthetic libsignal bundle');
  assert.deepEqual(await protectedOutbound.submit({ ...packet, ciphertext }, withSender), { status: 'accepted' });
  await inbound.publishSignalPreKey(localPreKey, withReceiver);
  const pending = await inbound.pending();
  assert.equal(pending.items[0].address.senderDeviceId, ownPeerId);
  assert.deepEqual(await inbound.fetch(pending.items[0], withReceiver), { ciphertext, expiresAtMs });
  assert.deepEqual(await inbound.acknowledge({ ...pending.items[0], digest: hexId('c') }, withReceiver), { status: 'acknowledged' });
  const beforeRetired = ownOperations.length;
  storedApproval = false;
  await assert.rejects(() => openOwnDeviceRelayMailbox({ capability: send, signal }), { code: 'DM_RELAY_MAILBOX_DENIED' });
  await assert.rejects(() => inbound.pending());
  assert.equal(ownOperations.length, beforeRetired);
  approved = false;
  ownLease.release();
  assert.equal(await ownLease.queryPermission('sender'), null);
  assert.equal(ownOperations.length, beforeRetired);
  const priorRoom = await acquireNativeTemporaryOwnDeviceRelay(ownRoomOptions);
  assert.ok(priorRoom);
  credentials.set('pawtalk:memberships:v2', JSON.stringify([{ ...record, address: address.replace('10.12.13.14', '10.12.13.15') }]));
  const beforeReplacement = relay.dials();
  assert.equal(await acquireNativeTemporaryOwnDeviceRelay(ownRoomOptions), null);
  await assert.rejects(() => priorRoom.queryPermission('recipient'));
  priorRoom.release();
  assert.equal(await acquireTemporaryRoomRoute({ ...routeOptions, expected: routeBinding }), null);
  assert.equal(await acquireTemporaryRoomRoute({ ...routeOptions, expected: opaqueReturnBinding }), null);
  assert.equal(relay.dials(), beforeReplacement, 'a persisted retry must not probe a replacement endpoint');
  assert.equal(await repeat.withCurrent(() => assert.fail('the joined room changed')), null);
  active = false;
  assert.equal(await lease.withCurrentGrant(grantScope, () => assert.fail('expired action')), null);
  assert.equal(await membership.readFriendsRelayEnrollmentPolicy({ ...query, requireCurrent: () => true }), null);
});

test('precredential Relay capability probe rejects unknown or stale compatibility and never follows redirects', async t => {
  const fixture = await relayCapabilitiesFixture(t);
  const { response } = fixture;
  for (const invalid of [
    { ...response, version: 2 }, { ...response, relayId: '6'.repeat(64) }, { ...response, generationId: '6'.repeat(64) },
    { ...response, features: routeFeatures.slice(0, -1) }, { ...response, features: [...routeFeatures.slice(0, -1), 'mailbox'] },
    { ...response, features: [...routeFeatures].reverse() }, { ...response, features: [...routeFeatures, 'extra'] },
    { ...response, serverMetadata: true },
  ]) {
    fixture.configure(value => ({ ...value, body: JSON.stringify(invalid) }));
    assert.equal(await fixture.probe(), null);
  }
  fixture.configure(value => ({ ...value, body: '{"version":1,' + value.body.slice(1) }));
  assert.equal(await fixture.probe(), null);
  fixture.configure(value => ({ ...value, body: 'x'.repeat(513) }));
  assert.equal(await fixture.probe(), null);
  fixture.configure(value => ({ ...value, headers: { 'Content-Type': ['application/json', 'text/html'] } }));
  assert.equal(await fixture.probe(), null);
  fixture.configure(value => ({ ...value, status: 404 }));
  assert.equal(await fixture.probe(), null);
  const prior = fixture.requests.length;
  fixture.configure(value => ({ ...value, status: 307, headers: { ...value.headers, Location: '/unexpected' } }));
  assert.equal(await fixture.probe(), null);
  assert.equal(fixture.requests.length, prior + 1);
  assert.ok(fixture.requests.every(request => request.url === '/api/dm/v1/capabilities'));
});

test('precredential Relay capability probe suppresses HTTP before pin, scope and cancellation checks', async t => {
  const fixture = await relayCapabilitiesFixture(t);
  const signal = AbortSignal.abort();
  assert.equal(await fixture.probe({ signal }), null);
  assert.equal(await fixture.probe({ requireCurrent: () => false }), null);
  for (const origin of ['https://127.0.0.1', 'https://169.254.169.254', 'https://relay.pawtalk.net/?x=y']) {
    assert.equal(await fixture.probe({ route: { ...fixture.route, origin } }), null);
  }
  assert.equal(fixture.dials(), 0);
  assert.equal(await fixture.probe({ route: { ...fixture.route, tlsFingerprint: '7'.repeat(64) } }), null);
  assert.equal(await fixture.probe({ withSend() {} }), null);
  let current = true;
  assert.equal(await fixture.probe({ requireCurrent: () => current, async openTLS(...args) {
    const opened = await fixture.openTLS(...args);
    current = false;
    return opened;
  } }), null);
  assert.equal(fixture.requests.length, 0);
  current = true;
  fixture.configure(value => { current = false; return value; });
  assert.equal(await fixture.probe({ requireCurrent: () => current }), null);
  assert.equal(fixture.requests.length, 1);

  const legacy = await relayCapabilitiesFixture(t, 'TLSv1.2');
  assert.equal(await legacy.probe(), null);
  assert.equal(legacy.dials(), 1);
  assert.equal(legacy.requests.length, 0);
});

async function fixture(t, onOperation = () => false, mutateChallenge = value => value, claims = {}, rosterChain = true,
  friendResolution = false, attachmentHeader, onUpload, resumeHeader, referenceHeader, directConsentHeader, directConsentIssueHeader,
  verifyFinish, siblingConsentHeader, consentIdentityHeader, consentPreKeyHeader, consentReceiptHeader) {
  const { key, cert, fingerprint } = fixtureCertificate();
  const { friendTargetHeader, directConsentRefreshHeader, directConsentRefreshRosterHeader, directConsentRefreshCompletionHeader,
    refreshedConsentReceiptHeader, alternateConsentHeader, alternateConsentRosterHeader, alternateConsentLookupHeader,
    readReceiptCapabilityHeader, fileGalleryCapabilityHeader, candidateConsentHeader, ownDeviceHeader, relayStorageHeader,
    sessionMaxAgeHeader, sessionReleaseHeader, preacceptEventsHeader, preacceptControlHeader,
    decisionHeadHeader, decisionHostHeader, decisionV7TransferHeader, decisionV7HolderLeaseHeader, directConsentTTLHeader,
    beginUnavailable,
    temporaryOwnDeviceConsentHeader, temporarySiblingRosterHeader, temporarySiblingReactivationHeader, ...claimFields } = claims;
  const expected = { fingerprint, relayId: hexId('1'), generationId: hexId('2'), profileId: hexId('3'),
    deviceId: hexId('4'), rosterHead: hexId('5'), scopes: 12, ...claimFields };
  const challenge = { relayId: expected.relayId, generationId: expected.generationId,
    profileId: expected.profileId, deviceId: expected.deviceId, rosterHead: expected.rosterHead, scopes: expected.scopes,
    runtimeId: '1'.repeat(32), nonce, issuedMs: 1_800_000_000_000, expiresMs: 1_800_000_005_000 };
  const seen = [];
  const sockets = new Set();
  let connects = 0;
  let tlsOpened = 0;
  let signingCalls = 0;
  let active = 0;
  let maxActive = 0;
  let failure;
  let injectedSocket;
  function reply(response, status, body, additionalHeaders = {}) {
    const encoded = Buffer.from(JSON.stringify(body));
    response.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': encoded.length, ...additionalHeaders });
    response.end(encoded);
  }
  async function handle(request, response) {
    try {
      active++;
      maxActive = Math.max(active, maxActive);
      assert.equal(request.httpVersion, '1.1');
      assert.equal(request.url, '/api/dm/v1/mailbox');
      if ((request.method === 'PUT' || request.method === 'PATCH') && onUpload) {
        assert.equal(request.headers.authorization, 'Bearer ' + token);
        assert.equal(request.headers['content-type'], 'application/octet-stream');
        assert.equal(request.headers.expect, '100-continue');
        const chunk = request.method === 'PATCH';
        seen.push({ op: chunk ? 'uploadAttachmentChunk' : 'uploadAttachment', objectId: request.headers['pawtalk-attachment-id'],
          length: request.headers['content-length'], ...(chunk && { offset: request.headers['pawtalk-attachment-offset'] }) });
        await onUpload(request, response, reply);
        return;
      }
      assert.equal(request.method, 'POST');
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const input = JSON.parse(Buffer.concat(chunks));
      seen.push(input);
      switch (input.op) {
        case 'begin':
          assert.equal(request.headers.authorization, undefined);
          assert.deepEqual(input, { op: 'begin', profileId: expected.profileId, deviceId: expected.deviceId,
            rosterHead: expected.rosterHead, scopes: expected.scopes });
          if (beginUnavailable) {
            if (beginUnavailable === 'text') {
              const body = 'relay unavailable\n';
              response.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8',
                'Content-Length': Buffer.byteLength(body) });
              response.end(body);
            } else reply(response, 503, { error: 'unavailable' });
            break;
          }
          reply(response, 200, { challenge: mutateChallenge(challenge) });
          break;
        case 'finish': {
          assert.equal(request.headers.authorization, undefined);
          if (verifyFinish) verifyFinish(input, request.socket, challenge);
          else assert.deepEqual(input, { op: 'finish', nonce, signature });
          const storage = typeof relayStorageHeader === 'function' ? relayStorageHeader() : relayStorageHeader;
          const ownDeviceConsent = typeof temporaryOwnDeviceConsentHeader === 'function'
            ? temporaryOwnDeviceConsentHeader() : temporaryOwnDeviceConsentHeader;
          const siblingReactivation = typeof temporarySiblingReactivationHeader === 'function'
            ? temporarySiblingReactivationHeader() : temporarySiblingReactivationHeader;
          reply(response, 200, { credential: token }, {
            ...(sessionMaxAgeHeader !== undefined && { 'PawTalk-Relay-Session-Max-Age-Ms': sessionMaxAgeHeader }),
            ...(sessionReleaseHeader !== undefined && { 'PawTalk-Relay-Session-Release': sessionReleaseHeader }),
            ...(storage !== undefined && { 'PawTalk-Relay-Storage': storage }),
            ...(ownDeviceConsent !== undefined && { 'PawTalk-Temporary-Own-Device-Consent': ownDeviceConsent }),
            ...(temporarySiblingRosterHeader !== undefined && { 'PawTalk-Temporary-Sibling-Roster': temporarySiblingRosterHeader }),
            ...(siblingReactivation !== undefined && { 'PawTalk-Temporary-Sibling-Reactivation': siblingReactivation }),
            ...(rosterChain && { 'PawTalk-Friend-Roster-Chain': '1' }),
            ...(friendTargetHeader !== undefined && { 'PawTalk-Friend-Target': friendTargetHeader }),
            ...(friendResolution && { 'PawTalk-Friend-Resolution': '1' }),
            ...(preacceptEventsHeader !== undefined && { 'PawTalk-Preaccept-Events': preacceptEventsHeader }),
            ...(preacceptControlHeader !== undefined && { 'PawTalk-Preaccept-Control': preacceptControlHeader }),
            ...(decisionHeadHeader !== undefined && { 'PawTalk-Decision-Head': decisionHeadHeader }),
            ...(decisionHostHeader !== undefined && { 'PawTalk-Friend-Decision-Host-Observe': decisionHostHeader }),
            ...(decisionV7TransferHeader !== undefined && { 'PawTalk-Friend-Decision-V7-Transfer': decisionV7TransferHeader }),
            ...(decisionV7HolderLeaseHeader !== undefined && { 'PawTalk-Friend-Decision-V7-Holder-Lease': decisionV7HolderLeaseHeader }),
            ...(attachmentHeader !== undefined && { 'PawTalk-Attachments': attachmentHeader }),
            ...(ownDeviceHeader !== undefined && { 'PawTalk-Own-Device-Sync': ownDeviceHeader }),
            ...(resumeHeader !== undefined && { 'PawTalk-Attachment-Resume': resumeHeader }),
            ...(referenceHeader !== undefined && { 'PawTalk-Attachment-References': referenceHeader }),
            ...(directConsentHeader !== undefined && { 'PawTalk-Direct-Consent': directConsentHeader }),
            ...(directConsentTTLHeader !== undefined && { 'PawTalk-Direct-Consent-TTL': directConsentTTLHeader }),
            ...(directConsentIssueHeader !== undefined && { 'PawTalk-Direct-Consent-Issue': directConsentIssueHeader }),
            ...(candidateConsentHeader !== undefined && { 'PawTalk-Route-Candidate-Consent': candidateConsentHeader }),
            ...(directConsentRefreshHeader !== undefined && { 'PawTalk-Direct-Consent-Refresh': directConsentRefreshHeader }),
            ...(directConsentRefreshRosterHeader !== undefined && { 'PawTalk-Direct-Consent-Refresh-Roster': directConsentRefreshRosterHeader }),
            ...(directConsentRefreshCompletionHeader !== undefined && { 'PawTalk-Direct-Consent-Refresh-Completion': directConsentRefreshCompletionHeader }),
            ...(siblingConsentHeader !== undefined && { 'PawTalk-Sibling-Consent': siblingConsentHeader }),
            ...(alternateConsentHeader !== undefined && { 'PawTalk-Alternate-Consent': alternateConsentHeader }),
            ...(alternateConsentRosterHeader !== undefined && { 'PawTalk-Alternate-Consent-Roster': alternateConsentRosterHeader }),
            ...(alternateConsentLookupHeader !== undefined && { 'PawTalk-Alternate-Consent-Lookup': alternateConsentLookupHeader }),
            ...(consentIdentityHeader !== undefined && { 'PawTalk-Consent-Signal-Identity': consentIdentityHeader }),
            ...(readReceiptCapabilityHeader !== undefined && { 'PawTalk-Read-Receipt-Capability': readReceiptCapabilityHeader }),
            ...(fileGalleryCapabilityHeader !== undefined && { 'PawTalk-File-Gallery-Capability': fileGalleryCapabilityHeader }),
            ...(consentPreKeyHeader !== undefined && { 'PawTalk-Consent-PreKey': consentPreKeyHeader }),
            ...(consentReceiptHeader !== undefined && { 'PawTalk-Consent-Receipt': consentReceiptHeader }),
            ...(refreshedConsentReceiptHeader !== undefined && { 'PawTalk-Refreshed-Consent-Receipt': refreshedConsentReceiptHeader }),
          });
          break;
        }
        default:
          assert.equal(request.headers.authorization === 'Bearer ' + token, true);
          if (await onOperation(input, response, reply, request)) break;
          await delay(5);
          if (input.op === 'submit') reply(response, 200, { sequence: '9223372036854775807' });
          else if (input.op === 'fetch') reply(response, 200, { ciphertext: bytes.toString('base64'), expiresAtMs: destination.expiresAtMs });
          else {
            assert.equal(input.op, 'acknowledge');
            reply(response, 200, { ok: true });
          }
      }
    } catch (error) {
      failure = error;
      response.destroy();
    } finally {
      active--;
    }
  }
  const server = https.createServer({ key, cert, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' }, handle);
  if (onUpload) server.on('checkContinue', handle);
  server.on('secureConnection', socket => {
    connects++;
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = 'https://127.0.0.1:' + server.address().port;
  t.after(async () => {
    injectedSocket?.destroy();
    for (const socket of sockets) socket.destroy();
    await new Promise(resolve => server.close(resolve));
    assert.equal(failure, undefined);
  });
  function options(overrides = {}) {
    return { origin, expected, async signChallenge(input) {
      signingCalls++;
      assert.equal(input.socket, injectedSocket);
      assert.deepEqual(input.expected, expected);
      assert.deepEqual(input.challenge, challenge);
      return { nonce, signature };
    }, async openTLS(selectedOrigin, _fingerprint, { signal }) {
      assert.equal(selectedOrigin, overrides.origin ?? origin);
      tlsOpened++;
      const socket = tls.connect({ host: '127.0.0.1', port: server.address().port, rejectUnauthorized: false,
        minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', signal });
      injectedSocket = socket;
      await once(socket, 'secureConnect');
      return { socket, origin: selectedOrigin };
    }, ...overrides };
  }
  return {
    seen, expected, origin, options,
    counts: () => ({ connects, tlsOpened, signingCalls, maxActive }),
    open: overrides => openRelayMailbox(options(overrides)),
  };
}

test('read-only own-device lookup closes its request and accepts the complete authenticated reply', async t => {
  let readOnly = true;
  const relay = await fixture(t, (input, response, reply, request) => {
    if (input.op === 'publishOwnDeviceSyncIdentity') {
      assert.equal(readOnly, false);
      assert.notEqual(request.headers.connection, 'close');
      reply(response, 200, { ok: true });
    } else {
      assert.equal(input.op, 'lookupOwnDeviceSync');
      if (readOnly) assert.equal(request.headers.connection, 'close');
      else assert.notEqual(request.headers.connection, 'close');
      reply(response, 200, lookupResult);
    }
    return true;
  }, value => value, { scopes: 32, ownDeviceHeader: '1' });
  const { fingerprint, relayId, generationId, profileId, deviceId, rosterHead } = relay.expected;
  const lookupResult = { rosterHead, routeRevision: 3, expiresAtMs: 1_800_000_004_000, peerSignalProof: { fixture: true } };
  const input = { route: { origin: relay.origin, relayId, generationId, tlsFingerprint: fingerprint }, profileId, deviceId,
    role: 'recipient', senderDeviceId: hexId('a'), recipientDeviceId: deviceId, rosterHead,
    authority: { current: () => true, withCurrent: async work => work() },
    devices: { signRelayOwnDeviceChallenge: relay.options().signChallenge }, openTLS: relay.options().openTLS,
    signal: new AbortController().signal,
  };
  assert.deepEqual(await queryOwnDeviceRelayPermission({ ...input, publishIdentity: false }), lookupResult);
  readOnly = false;
  assert.deepEqual(await queryOwnDeviceRelayPermission({ ...input, localSignalProof: { profileId, deviceId, rosterHead,
    signalPublicKey: 'fixture', signature } }), lookupResult);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish', 'lookupOwnDeviceSync', 'begin', 'finish',
    'publishOwnDeviceSyncIdentity', 'lookupOwnDeviceSync']);
});

test('pinned content lookup requires complete purpose pair revisions and issue identity', async t => {
  let currentReply;
  const relay = await fixture(t, (input, response, reply) => {
    assert.equal(input.op, 'lookupOwnDeviceContent');
    reply(response, 200, currentReply);
    return true;
  }, value => value, { scopes: 64, ownDeviceHeader: '1' });
  const { fingerprint, relayId, generationId, profileId, deviceId, rosterHead } = relay.expected;
  const peerDeviceId = hexId('a');
  currentReply = { rosterHead, routeRevision: 2 ** 50 + 1, expiresAtMs: 1_800_000_004_000,
    peerSignalProof: { fixture: true }, approvalDigest: hexId('b'),
    approvalRevision: 2 ** 50 + 1, approvalOperation: hexId('c'),
    permissionRevisions: [2 ** 50 + 1, 2 ** 50 + 2] };
  const input = { route: { origin: relay.origin, relayId, generationId, tlsFingerprint: fingerprint },
    profileId, deviceId, role: 'sender', senderDeviceId: deviceId, recipientDeviceId: peerDeviceId,
    rosterHead, authority: { current: () => true, withCurrent: async work => work() },
    devices: { signRelayOwnDeviceContentChallenge: relay.options().signChallenge },
    openTLS: relay.options().openTLS, signal: new AbortController().signal,
    publishIdentity: false, content: true };
  assert.deepEqual(await queryOwnDeviceRelayPermission(input), currentReply);
  for (const changed of [
    { approvalOperation: undefined }, { approvalRevision: 2 ** 50 + 2 },
    { routeRevision: 2 ** 50 + 2 }, { permissionRevisions: [4, 2 ** 50 + 2] },
  ]) {
    const saved = currentReply;
    currentReply = { ...saved, ...changed };
    await assert.rejects(queryOwnDeviceRelayPermission(input), { code: 'DM_RELAY_MAILBOX_PROTOCOL' });
    currentReply = saved;
  }
});

test('shared Community v3 operations stay on the exact pinned credential and require a send fence', async t => {
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op === 'recordSharedCommunityConsent') {
      reply(response, 200, { revision: input.sharedCommunityConsent.revision });
      return true;
    }
    if (input.op === 'proveCommonCommunityV3') {
      reply(response, 200, { proof: { version: 3 }, hostAttestation: { schema: 1 } });
      return true;
    }
    return false;
  });
  const mailbox = await relay.open();
  t.after(() => mailbox.close());
  const selected = relay.expected;
  const action = { version: 1, serverId: '1'.repeat(32), cutoverDigest: hexId('a'),
    relayId: selected.relayId, generationId: selected.generationId,
    ownerFriendsProfileId: selected.profileId, peerFriendsProfileId: hexId('b'),
    friendsDeviceId: selected.deviceId, friendsRosterHead: selected.rosterHead,
    communityProfileId: hexId('c'), communityDeviceId: hexId('d'), grantId: 'grant-1',
    purpose: 'shared-community-card-v1', state: 'active', revision: 1,
    issuedAtMs: 1_800_000_000_000, expiresAtMs: 1_800_000_030_000,
    friendsSignature: 'A'.repeat(86), communitySignature: 'B'.repeat(86) };
  const request = { serverId: action.serverId, cutoverDigest: action.cutoverDigest,
    relayId: selected.relayId, generationId: selected.generationId,
    policyRevision: 3, policyDigest: hexId('e'), nonce: hexId('f'),
    expiresAtMs: 1_800_000_030_000,
    first: { friendsProfileId: selected.profileId, friendsDeviceId: selected.deviceId,
      friendsRosterHead: selected.rosterHead, grantId: 'grant-1',
      communityProfileId: hexId('c'), communityDeviceId: hexId('d'), signature: '' },
    second: { friendsProfileId: hexId('b'), friendsDeviceId: hexId('a'),
      friendsRosterHead: hexId('b'), grantId: 'grant-2',
      communityProfileId: hexId('e'), communityDeviceId: hexId('f'), signature: '' } };
  const storedRequest = { version: 3, request, firstRevision: 1, secondRevision: 1 };
  let handoffs = 0;
  const guard = { withSend: work => { handoffs++; return work(); } };
  assert.deepEqual(await mailbox.recordSharedCommunityConsent(action, guard), { revision: 1 });
  assert.deepEqual(await mailbox.proveCommonCommunityV3(storedRequest, guard),
    { proof: { version: 3 }, hostAttestation: { schema: 1 } });
  assert.equal(handoffs, 2);
  assert.deepEqual(relay.seen.slice(-2).map(item => item.op),
    ['recordSharedCommunityConsent', 'proveCommonCommunityV3']);
  await assert.rejects(mailbox.recordSharedCommunityConsent(action), { code: 'DM_RELAY_MAILBOX_INVALID' });
  await assert.rejects(mailbox.proveCommonCommunityV3(storedRequest), { code: 'DM_RELAY_MAILBOX_INVALID' });
  await assert.rejects(mailbox.recordSharedCommunityConsent({ ...action, relayId: hexId('c') }, guard),
    { code: 'DM_RELAY_MAILBOX_INVALID' });
});

test('announced Relay credential lifetime retires a pooled mailbox before the server rejects it', async t => {
  const relay = await fixture(t, () => false, value => value, { sessionMaxAgeHeader: '5010' });
  const first = await relay.open();
  const { profileId, deviceId } = relay.expected;
  assert.ok(readAuthenticatedDirectMailboxRoute(first, profileId, deviceId, 'send'));
  await delay(25);
  assert.throws(() => readAuthenticatedDirectMailboxRoute(first, profileId, deviceId, 'send'), denied);
  await assert.rejects(first.submit(destination), closed);
  const renewed = await relay.open();
  t.after(() => renewed.close());
  assert.ok(readAuthenticatedDirectMailboxRoute(renewed, profileId, deviceId, 'send'));
  assert.deepEqual(relay.counts(), { connects: 2, tlsOpened: 2, signingCalls: 2, maxActive: 1 });
});

test('malformed Relay credential lifetime fails the pinned handshake closed', async t => {
  const relay = await fixture(t, () => false, value => value, { sessionMaxAgeHeader: 'unbounded' });
  await assert.rejects(relay.open(), protocol);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
});

test('session release drains the pinned mailbox tail and rejects later work', async t => {
  let started;
  let finish;
  const entered = new Promise(resolve => { started = resolve; });
  const hold = new Promise(resolve => { finish = resolve; });
  const relay = await fixture(t, async (input, response, reply) => {
    if (input.op === 'submit') {
      started();
      await hold;
      reply(response, 200, { sequence: '1' });
      return true;
    }
    if (input.op === 'releaseSession') {
      reply(response, 200, { released: true });
      return true;
    }
    return false;
  }, value => value, { sessionReleaseHeader: '1' });
  const mailbox = await relay.open();
  const submitted = mailbox.submit(destination);
  await entered;
  const released = mailbox.release();
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish', 'submit']);
  await assert.rejects(mailbox.submit(destination), closed);
  finish();
  await submitted;
  assert.equal(await released, true);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish', 'submit', 'releaseSession']);
  assert.equal(await mailbox.release(), true);
});

test('legacy Relay closes without attempting session release', async t => {
  const relay = await fixture(t);
  const mailbox = await relay.open();
  assert.equal(await mailbox.release(), false);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
  await assert.rejects(mailbox.submit(destination), closed);
});

test('native direct inbox opens Whisper and fences PreKey continuations to the crossed requester lease', async t => {
  const relay = await fixture(t);
  const { profileId, deviceId } = relay.expected;
  const mailbox = await relay.open({ origin: 'https://relay.pawtalk.net' });
  t.after(() => mailbox.close());
  const route = readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, 'send');
  const peerProfileId = hexId('a');
  const peerDeviceId = hexId('b');
  const address = { recipientProfileId: profileId, recipientDeviceId: deviceId,
    senderProfileId: peerProfileId, senderDeviceId: peerDeviceId, envelopeId: hexId('c') };
  const raw = resolutionStorage(t, profileId, true);
  class PublicKey {
    static deserialize(encoded) { return new PublicKey(encoded); }
    constructor(encoded) { this.encoded = Buffer.from(encoded); }
    serialize() { return Buffer.from(this.encoded); }
    equals(other) { return this.encoded.equals(other.encoded); }
  }
  class PrivateKey {
    static deserialize(encoded) { return new PrivateKey(encoded); }
    constructor(encoded) { this.encoded = Buffer.from(encoded); }
    serialize() { return Buffer.from(this.encoded); }
    getPublicKey() { return new PublicKey(Buffer.concat([Buffer.of(5), this.encoded])); }
  }
  let decrypted = 0;
  let continued = 0;
  let continuationMode = 'known';
  let receiptEncryptions = 0;
  class SignalStore {}
  const api = { PublicKey, PrivateKey,
    ProtocolAddress: { new: (name, deviceId) => ({ name: () => name, deviceId: () => deviceId }) },
    CiphertextMessageType: { Whisper: 2, PreKey: 3 }, SignalMessage: { deserialize: packet => packet },
    PreKeySignalMessage: { deserialize: packet => ({ id: packet[0], preKeyId: () => 1 }) },
    SessionRecord: { deserialize(bytes) {
      const current = bytes[0] === 1;
      return { hasCurrentState: () => current };
    } },
    SessionStore: SignalStore, IdentityKeyStore: SignalStore, PreKeyStore: SignalStore,
    SignedPreKeyStore: SignalStore, KyberPreKeyStore: SignalStore,
    async signalDecrypt(packet) { decrypted++; return packet; },
    async signalDecryptPreKey(packet, remote, _local, sessions, _identity, ec, signed, kyber) {
      if (continuationMode === 'forbidden') {
        for (const read of [() => ec.getPreKey(1), () => signed.getSignedPreKey(2), () => kyber.getKyberPreKey(3)]) {
          await assert.rejects(read, /cannot provision or consume a prekey/);
        }
      } else if (continuationMode === 'archive') {
        await sessions.saveSession(remote, { serialize: () => Buffer.of(0) });
      }
      continued++;
      return Buffer.of(packet.id);
    },
    async signalEncrypt(plaintext) {
      assert.equal(JSON.parse(plaintext.toString('utf8')).kind, 'saved');
      const encrypted = Buffer.of(++receiptEncryptions, 0x31);
      return { type: () => 2, serialize: () => encrypted };
    },
  };
  await raw.transaction(tx => provisionDMSignalIdentity(tx, { profileId, deviceId, registrationId: 7 },
    new PrivateKey(Buffer.alloc(32, 21))));
  const pin = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 17)]).toString('base64url');
  let now = 1_800_000_000_000;
  let authorized = true;
  let releases = 0;
  let acquisitions = 0;
  let held = false;
  let supportsInteractive = true;
  let authority = { context: { localProfileId: profileId, localDeviceId: deviceId, peerProfileId, peerDeviceId, route },
    pin, expiresAtMs: now + 500, routeBinding: { digest: hexId('d'), sendRevision: 9, receiveRevision: 11 } };
  const store = { transaction(work) {
    assert.equal(held, true);
    return raw.transaction(work);
  }, delivery: bind => raw.delivery(bind) };
  const provider = createNativeFriendsDirectInbox({ api, devices: { get: async () => ({ profileId, deviceId }) },
    interactive: { limits: { maxPayloadBytes: 4096, maxEnvelopeRecords: 8, maxAdmissionBytes: 8192,
      journal: { maxEventBytes: 2048, maxEvents: 8, maxJournalBytes: 8192 } },
    supportsPeer(permission) {
      if (!supportsInteractive) return false;
      assert.deepEqual(permission, { ...authority.context, consentDigest: authority.routeBinding.digest });
      return true;
    } },
    subscribeRoutes() {}, clock: () => now, async acquireRoute(input) {
      acquisitions++;
      assert.deepEqual([input.profileId, input.peerId, input.peerDeviceId, input.route], [profileId, peerProfileId, peerDeviceId, route]);
      assert.equal(input.storage, store);
      assert.equal(input.requireCurrent(), true);
      return { ...authority, mailbox,
        requireCurrent: () => true,
        async withCurrent(work) {
          if (!authorized) return null;
          held = true;
          try { return await work(); } finally { held = false; }
        },
        release() { releases++; },
      };
    } });
  assert.equal(await provider.getDeviceId({ profileId }), deviceId);
  const resolvePeer = changes => provider.resolvePeer({ address, route, store, requireCurrent: () => true, ...changes });
  assert.equal(await resolvePeer({ address: { ...address, recipientDeviceId: hexId('f') } }), null);
  assert.equal(acquisitions, 0);
  const exact = authority;
  authority = { ...exact, context: { ...exact.context, peerDeviceId: hexId('f') } };
  assert.equal(await resolvePeer(), null);
  authority = { ...exact, pin: pin.slice(0, -1) + '=' };
  assert.equal(await resolvePeer(), null);
  assert.equal(releases, 2);
  authority = exact;
  const peer = await resolvePeer();
  assert.equal(peer.receiptRoute, mailbox);
  assert.equal(peer.requireCurrent(), true);
  const decrypt = packet => peer.withCurrent(() => peer.storage.transaction(tx => tx.decryptMessage(address, packet)));
  await assert.rejects(decrypt(Buffer.of(3, 1)), DMSignalPacketRejected);
  assert.deepEqual(await decrypt(Buffer.of(2, 9)), Buffer.of(9));
  assert.equal(decrypted, 1);

  supportsInteractive = false;
  const textOnly = await resolvePeer();
  assert.equal(textOnly.interactive, undefined);
  assert.deepEqual(await textOnly.withCurrent(() => textOnly.storage.transaction(tx => tx.decryptMessage(address, Buffer.of(2, 10)))),
    Buffer.of(10));
  textOnly.release();
  supportsInteractive = true;

  const binding = nativeInteractiveScope({ context: { localProfileId: peerProfileId, localDeviceId: peerDeviceId,
    peerProfileId: profileId, peerDeviceId: deviceId, route },
  routeBinding: { digest: authority.routeBinding.digest, sendRevision: authority.routeBinding.receiveRevision } }, true);
  const rootEventId = hexId('1');
  const options = [rootEventId, hexId('2')];
  const body = { objectId: hexId('3'), rootMessageId: hexId('4'), rootEventId, authorProfileId: peerProfileId,
    writerSequence: 1, previousWriterEventId: null,
    event: { id: rootEventId, type: 'poll.create', parents: [], actorProfileId: peerProfileId, options,
      closeDeviceRef: interactiveDeviceRef(peerDeviceId, binding.originAuthorization) },
    definition: { title: 'An exact native poll', labels: options.map(optionId => ({ optionId, label: optionId[0] })), showInterim: false } };
  const receive = (target, retireBeforeCommit = false, recipientAuthorization = binding.recipientAuthorization) =>
    acceptDiscoveredDMEnvelope({ address: target,
    ciphertext: Buffer.concat([Buffer.of(2), encodeDMInteractiveEnvelope(target, body, { maxPayloadBytes: 4096,
      originAuthorization: binding.originAuthorization, recipientAuthorization })]),
    storage: { transaction: work => peer.withCurrent(() => peer.storage.transaction(async tx => {
      const result = await work(tx);
      if (retireBeforeCommit) supportsInteractive = false;
      return result;
    }, peer.beforeCommit)) }, interactive: peer.interactive });
  await assert.rejects(receive({ ...address, envelopeId: hexId('e') }), /Invalid protected Friends interactive admission/);
  await assert.rejects(receive(address, false, hexId('f')), { code: 'DM_INTERACTIVE_ENVELOPE_INVALID' });
  await assert.rejects(receive(address, true), /authority is no longer current/);
  assert.equal(await raw.transaction(tx => tx.getIncomingInteractive(address)), null);
  supportsInteractive = true;
  const accepted = await receive(address);
  assert.equal(accepted.kind, 'friends-interactive');
  assert.equal(accepted.historyChanged, true);
  assert.deepEqual(accepted.receipt, Buffer.of(2, 2, 0x31));
  const replay = await receive(address);
  assert.equal(replay.duplicate, true);
  assert.deepEqual(replay.receipt, accepted.receipt);
  assert.equal(receiptEncryptions, 2);
  authorized = false;
  await assert.rejects(decrypt(Buffer.of(2, 9)), /authority is no longer current/);
  now = authority.expiresAtMs;
  assert.equal(peer.requireCurrent(), false);
  peer.release();
  peer.release();
  assert.equal(releases, 4);

  authorized = true;
  supportsInteractive = false;
  now = exact.expiresAtMs - 200;
  const crossed = { ...exact.context, direction: 'outgoing', episodeId: hexId('a') };
  const continuation = { ...exact, context: crossed, continueExistingSession: true };
  const openContinuation = resolved => resolved.withCurrent(() =>
    resolved.storage.transaction(tx => tx.decryptMessage(address, Buffer.of(3, 11)), resolved.beforeCommit));
  authority = continuation;
  const missingSession = await resolvePeer();
  await assert.rejects(openContinuation(missingSession), /requires an existing session/);
  missingSession.release();
  assert.equal(continued, 0);

  const peerKey = `${profileId}.${deviceId}:${peerProfileId}.${peerDeviceId}`;
  await raw.transaction(async tx => {
    await tx.putState('session', peerKey, Buffer.of(1));
    await tx.putState('identity-peer', peerKey, Buffer.from(pin, 'base64url'));
  });
  for (const denied of [
    { ...continuation, continueExistingSession: false },
    { ...continuation, context: { ...crossed, direction: 'incoming' } },
    { ...continuation, context: { ...crossed, episodeId: 'invalid' } },
    { ...continuation, context: { ...crossed, kind: 'sibling' } },
    { ...continuation, standby: true },
  ]) {
    authority = denied;
    const resolved = await resolvePeer();
    await assert.rejects(openContinuation(resolved), DMSignalPacketRejected);
    resolved.release();
  }
  assert.equal(continued, 0);
  authority = continuation;
  const resolved = await resolvePeer();
  assert.equal(resolved.isEstablishedPacket(Buffer.of(3, 11)), false, 'other lanes keep requiring Whisper framing');
  assert.deepEqual(await openContinuation(resolved), Buffer.of(11));
  assert.equal(continued, 1);
  continuationMode = 'forbidden';
  await assert.rejects(openContinuation(resolved), /cannot provision or consume a prekey/);
  continuationMode = 'archive';
  await assert.rejects(openContinuation(resolved), /cannot retire the current session/);
  assert.deepEqual(await raw.transaction(tx => tx.getState('session', peerKey)), Buffer.of(1));
  await assert.rejects(resolved.withCurrent(() => resolved.storage.transaction(tx => {
    now = exact.expiresAtMs;
    return tx.decryptMessage(address, Buffer.of(3, 11));
  })), DMSignalPacketRejected);
  assert.equal(continued, 3, 'expired crossed lease does not enter native crypto');
  resolved.release();
});

test('authenticates and serializes the mailbox on one pinned HTTP/1.1 socket', async t => {
  const relay = await fixture(t);
  const mailbox = await relay.open();
  const submitted = Buffer.from(bytes);
  const sequence = mailbox.submit({ ...destination, ciphertext: submitted });
  submitted.fill(0);
  const fetched = mailbox.fetch(address);
  const ack = mailbox.acknowledge(address, digest);
  assert.deepEqual(await Promise.all([sequence, fetched, ack]), [
    '9223372036854775807', { ciphertext: bytes, expiresAtMs: destination.expiresAtMs }, undefined,
  ]);
  assert.deepEqual(relay.seen.slice(2), [
    { op: 'submit', ...destination, ciphertext: bytes.toString('base64') },
    { op: 'fetch', ...address },
    { op: 'acknowledge', ...address, digest },
  ]);
  assert.deepEqual(relay.counts(), { connects: 1, tlsOpened: 1, signingCalls: 1, maxActive: 1 });
  mailbox.close();
  mailbox.close();
  await assert.rejects(mailbox.fetch(address), closed);
  assert.equal(relay.seen.length, 5);
});

test('Relay storage class requires one recognized finish header on the authenticated send mailbox', async t => {
  let header;
  const relay = await fixture(t, (input, response, reply) => {
    assert.equal(input.op, 'submit');
    reply(response, 200, { sequence: '18' }, { 'PawTalk-Relay-Storage': 'persistent' });
    return true;
  }, undefined, { relayStorageHeader: () => header });
  const [profile, device] = [relay.expected.profileId, relay.expected.deviceId];
  const storage = mailbox => readAuthenticatedDirectMailboxStorage(mailbox, profile, device);
  assert.throws(() => storage({ storageClass: 'persistent' }), denied);
  for (const [advertised, expected] of [
    ['volatile', 'volatile'], ['persistent', 'persistent'], [undefined, undefined], ['Persistent', undefined],
    [['volatile', 'volatile'], undefined], [['volatile', 'persistent'], undefined], ['volatile, persistent', undefined],
  ]) {
    header = advertised;
    const mailbox = await relay.open({ origin: 'https://relay.pawtalk.net' });
    assert.equal(storage(mailbox), expected);
    assert.throws(() => readAuthenticatedDirectMailboxStorage(mailbox, profile, hexId('9')), denied);
    assert.equal(await mailbox.submit(destination), '18');
    assert.equal(storage(mailbox), expected, 'a submit response header must not replace the authenticated finish observation');
    mailbox.close();
    assert.throws(() => storage(mailbox), denied);
  }
});

function temporaryOwnDeviceOffer(expected, peerDeviceId, now = Date.now()) {
  const { relayId, generationId, profileId, deviceId, rosterHead } = expected;
  const terms = { relayId, generationId, profileId, rosterHead, deviceIds: [deviceId, peerDeviceId].sort(),
    witnessRevisions: [1, 2], permissionRevisions: [0, 0], nonce, challengeExpiresAtMs: now + 30_000,
    permissionExpiresAtMs: now + 100_000 };
  return { ...terms, digest: temporaryOwnDeviceConsentOfferDigest(terms) };
}

test('temporary own-device controls require an authenticated volatile singleton feature and guard every request', async t => {
  let marker;
  let storage;
  let returnedOffer;
  const peerDeviceId = hexId('b');
  const relay = await fixture(t, ({ op, ...input }, response, reply) => {
    assert.equal(input.peerDeviceId, peerDeviceId);
    if (op === 'prepareTemporaryOwnDeviceConsent') reply(response, 200, returnedOffer);
    else {
      assert.equal(input.digest, returnedOffer.digest);
      reply(response, 200, { status: op === 'confirmTemporaryOwnDeviceConsent' ? 'waiting' : 'revoked' });
    }
    return true;
  }, undefined, { relayStorageHeader: () => storage, temporaryOwnDeviceConsentHeader: () => marker });
  const guard = { withSend: start => start() };
  returnedOffer = temporaryOwnDeviceOffer(relay.expected, peerDeviceId);
  for (const [advertisedMarker, advertisedStorage] of [['1', 'persistent'], ['1', undefined], ['1', ['volatile', 'volatile']],
    [undefined, 'volatile'], [['1', '1'], 'volatile'], ['1, 1', 'volatile']]) {
    marker = advertisedMarker;
    storage = advertisedStorage;
    const mailbox = await relay.open();
    assert.equal(mailbox.supportsTemporaryOwnDeviceConsent, false);
    await assert.rejects(mailbox.prepareTemporaryOwnDeviceConsent({ peerDeviceId }, guard), denied);
    mailbox.close();
  }
  assert.equal(relay.seen.length, 12, 'all feature-denied attempts stopped at authentication');
  marker = '1';
  storage = 'volatile';
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsTemporaryOwnDeviceConsent, true);
  await assert.rejects(mailbox.prepareTemporaryOwnDeviceConsent({ peerDeviceId }), invalid);
  await assert.rejects(mailbox.prepareTemporaryOwnDeviceConsent({ peerDeviceId: relay.expected.deviceId }, guard), invalid);
  await assert.rejects(mailbox.prepareTemporaryOwnDeviceConsent({ peerDeviceId }, { withSend() {} }), invalid);
  assert.deepEqual(await mailbox.prepareTemporaryOwnDeviceConsent({ peerDeviceId }, guard), returnedOffer);
  const digest = returnedOffer.digest;
  assert.deepEqual(await mailbox.confirmTemporaryOwnDeviceConsent({ peerDeviceId, digest, signature }, guard), { status: 'waiting' });
  assert.deepEqual(await mailbox.revokeTemporaryOwnDeviceConsent({ peerDeviceId, digest, requestId: hexId('a') }, guard), { status: 'revoked' });
  // Valid digest for another room cannot authorize this socket.
  returnedOffer = temporaryOwnDeviceOffer({ ...relay.expected, generationId: hexId('c') }, peerDeviceId);
  await assert.rejects(mailbox.prepareTemporaryOwnDeviceConsent({ peerDeviceId }, guard), protocol);
  assert.equal(mailbox.supportsTemporaryOwnDeviceConsent, false);

  const receiveOnly = await fixture(t, undefined, undefined,
    { scopes: 8, relayStorageHeader: 'volatile', temporaryOwnDeviceConsentHeader: '1' });
  const receiveMailbox = await receiveOnly.open();
  assert.equal(receiveMailbox.supportsTemporaryOwnDeviceConsent, false);
  await assert.rejects(receiveMailbox.prepareTemporaryOwnDeviceConsent({ peerDeviceId }, guard), denied);
  receiveMailbox.close();
});

test('native temporary own-device control binds the retained room and releases mailbox and gates before user confirmation', async t => {
  const peerDeviceId = hexId('b');
  let returnedOffer;
  let signingCalls = 0;
  let held = false;
  let leaseOpen = false;
  let live = true;
  let released = 0;
  let lastMailbox;
  let confirmStatus = 'active';
  const relay = await fixture(t, ({ op, ...body }, response, reply) => {
    assert.equal(held, false);
    assert.equal(body.peerDeviceId, peerDeviceId);
    switch (op) {
      case 'prepareTemporaryOwnDeviceConsent':
        reply(response, 200, returnedOffer);
        break;
      case 'confirmTemporaryOwnDeviceConsent':
        assert.deepEqual(body, { peerDeviceId, digest: returnedOffer.digest, signature });
        reply(response, 200, { status: confirmStatus });
        break;
      case 'revokeTemporaryOwnDeviceConsent':
        assert.deepEqual(body, { peerDeviceId, digest: returnedOffer.digest, requestId: hexId('a') });
        reply(response, 200, { status: 'revoked' });
        break;
      default: assert.fail(op);
    }
    return true;
  }, undefined, { relayStorageHeader: 'volatile', temporaryOwnDeviceConsentHeader: '1' });
  const { profileId, deviceId, rosterHead, relayId, generationId, fingerprint } = relay.expected;
  const now = Date.now();
  let clockNow = now;
  returnedOffer = temporaryOwnDeviceOffer(relay.expected, peerDeviceId, now);
  const { signChallenge, openTLS } = relay.options();
  const authorityId = hexId('c');
  const endpointId = hexId('e');
  const serverId = 'd'.repeat(32);
  const room = { serverId, authorityId, relayId, generationId };
  const action = { serverId, profileId, deviceId, peerDeviceId, expected: { authorityId, endpointId, relayId, generationId },
    expectedRosterHead: rosterHead, signal: new AbortController().signal, requireCurrent: () => live };
  let onboardedPeer = peerDeviceId;
  async function withAuthority(work) {
    assert.equal(held, false);
    held = true;
    try { return await work(() => leaseOpen && live); } finally { held = false; }
  }
  const control = createNativeTemporaryOwnDeviceConsentControl({ clock: () => clockNow,
    devices: { async signTemporaryOwnDeviceConsent({ offer, expected, withCurrent }) {
      assert.equal(held, false);
      assert.equal(lastMailbox.supportsTemporaryOwnDeviceConsent, false);
      assert.deepEqual(offer, returnedOffer);
      assert.deepEqual(expected, { relayId, generationId, profileId, deviceId, peerDeviceId, rosterHead });
      return withCurrent(check => {
        assert.equal(held, true);
        assert.equal(check(), true);
        signingCalls++;
        return signature;
      });
    } },
    async acquireRoom({ ownDevicePeerId, expected, expectedRosterHead, requireCurrent, signal }) {
      assert.deepEqual(expected, action.expected);
      assert.equal(ownDevicePeerId, peerDeviceId);
      assert.equal(expectedRosterHead, rosterHead);
      leaseOpen = true;
      const expiresAtMs = now + 120_000;
      return { route: { origin: relay.origin, tlsFingerprint: fingerprint, relayId, generationId },
        scope: { profileId, deviceId, origin: relay.origin, fingerprint }, rosterHead, endpointId, authorityId, expiresAtMs,
        ownDevicePeer: { deviceId: onboardedPeer, rosterHead, expiresAtMs }, openTLS, signChallenge, signal,
        withAuthority, withCurrent: withAuthority, requireCurrent,
        release() { leaseOpen = false; released++; } };
    },
    async openMailbox(options) { lastMailbox = await openRelayMailbox(options); return lastMailbox; },
  });
  const confirmPrompt = { temporaryRoom: room, profileId, deviceId, peerDeviceId, digest: returnedOffer.digest,
    challengeExpiresAtMs: returnedOffer.challengeExpiresAtMs, permissionExpiresAtMs: returnedOffer.permissionExpiresAtMs };
  assert.equal(await control.confirm(action), null);
  assert.equal(await control.confirm(action, () => false), null);
  assert.equal(signingCalls, 0);
  assert.equal(await control.confirm(action, () => { live = false; return true; }), null);
  assert.equal(signingCalls, 0);
  live = true;
  onboardedPeer = hexId('f');
  assert.equal(await control.confirm(action, () => assert.fail('denied peer reached approval')), null);
  assert.equal(relay.seen.filter(entry => entry.op === 'prepareTemporaryOwnDeviceConsent').length, 2);
  assert.equal(relay.seen.some(entry => entry.op === 'confirmTemporaryOwnDeviceConsent'), false);
  onboardedPeer = peerDeviceId;
  assert.equal(await control.confirm(action, () => { clockNow = returnedOffer.challengeExpiresAtMs; return true; }), null);
  assert.equal(signingCalls, 0);
  clockNow = now;
  const approve = async prompt => {
    assert.deepEqual(prompt, confirmPrompt);
    assert.equal(held, false);
    assert.equal(leaseOpen, false);
    assert.equal(lastMailbox.supportsTemporaryOwnDeviceConsent, false);
    return true;
  };
  const approval = { digest: returnedOffer.digest, rosterHead, permissionRevisions: returnedOffer.permissionRevisions,
    permissionExpiresAtMs: returnedOffer.permissionExpiresAtMs, category: 'nickname' };
  for (const status of ['waiting', 'active']) {
    confirmStatus = status;
    assert.deepEqual(await control.confirm(action, approve), { status, digest: returnedOffer.digest, approval });
  }
  assert.equal(signingCalls, 2);
  const revoke = { ...action, requestId: hexId('a'), digest: returnedOffer.digest };
  assert.equal(await control.revoke(revoke, () => false), null);
  assert.deepEqual(await control.revoke(revoke, () => true), { status: 'revoked', digest: returnedOffer.digest });
  assert.equal(released, 11);
  assert.equal(leaseOpen, false);
  assert.equal(lastMailbox.supportsTemporaryOwnDeviceConsent, false);
});

test('local handshake authority fences both identity and signed proof handoffs', async t => {
  for (const stopOn of [1, 2]) {
    const relay = await fixture(t);
    let writes = 0;
    await assert.rejects(relay.open({ withHandshakeSend(start) {
      if (++writes === stopOn) return;
      start();
    } }), invalid);
    assert.deepEqual(relay.seen.map(({ op }) => op), stopOn === 1 ? [] : ['begin']);
    assert.equal(relay.counts().signingCalls, stopOn - 1);
  }
});

test('ordinary submit sends one exact optional safe route revision without fallback', async t => {
  const relay = await fixture(t);
  const mailbox = await relay.open();
  for (const routeRevision of [undefined, null, 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, '2']) {
    await assert.rejects(mailbox.submit({ ...destination, routeRevision }), invalid);
  }
  const submitted = { ...destination, routeRevision: Number.MAX_SAFE_INTEGER };
  const result = mailbox.submit(submitted, { withSend(start) { start(); } });
  submitted.routeRevision = 3;
  assert.equal(await result, '9223372036854775807');
  assert.deepEqual(relay.seen.slice(2), [{ op: 'submit', ...destination, ciphertext: bytes.toString('base64'),
    routeRevision: Number.MAX_SAFE_INTEGER }]);
  mailbox.close();
});

const attachmentReservation = {
  requestId: hexId('1'), recipientId: destination.recipientId, recipientDeviceId: destination.recipientDeviceId,
  envelopeId: destination.envelopeId, expiresAtMs: destination.expiresAtMs, ciphertextBytes: bytes.length, digest,
};
const attachedDestination = { ...destination, attachmentIds: [hexId('2'), hexId('3')] };

test('attachment controls preserve order and the ciphertext ceiling through the authorized handoff', async t => {
  let attempts = 0;
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op === 'reserveAttachment') {
      reply(response, 200, { objectId: hexId('2'), state: attempts++ ? 'published' : 'reserved' });
    } else if (input.op === 'submitWithAttachments') {
      reply(response, 200, { sequence: '92' });
    } else return false;
    return true;
  }, undefined, {}, true, false, '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsAttachments, true);
  assert.deepEqual(await mailbox.reserveAttachment(attachmentReservation), { objectId: hexId('2'), state: 'reserved' });
  assert.deepEqual(await mailbox.reserveAttachment(attachmentReservation), { objectId: hexId('2'), state: 'published' });

  const ciphertext = Buffer.alloc(256 * 1024, 0xf0);
  const encoded = ciphertext.toString('base64');
  const ids = Array.from({ length: 32 }, (_, index) => (index + 1).toString(16).padStart(64, '0'));
  const originalIds = [...ids];
  let releaseHandoff;
  const wait = new Promise(resolve => { releaseHandoff = resolve; });
  const submission = mailbox.submitWithAttachments({ ...destination, ciphertext, attachmentIds: ids }, {
    async withSend(handoff) {
      await wait;
      assert.equal(relay.seen.length, 4);
      handoff();
    },
  });
  ciphertext.fill(0);
  ids.reverse();
  releaseHandoff();
  assert.equal(await submission, '92');
  assert.deepEqual(relay.seen.slice(2), [
    { op: 'reserveAttachment', ...attachmentReservation },
    { op: 'reserveAttachment', ...attachmentReservation },
    { op: 'submitWithAttachments', ...destination, ciphertext: encoded, attachmentIds: originalIds },
  ]);
  assert.deepEqual(relay.counts(), { connects: 1, tlsOpened: 1, signingCalls: 1, maxActive: 1 });
});

test('attachment capability, send scope and local validation deny traffic without falling back to submit', async t => {
  for (const header of [undefined, '2', ['1', '1']]) {
    const legacy = await fixture(t, (input, response, reply) => {
      assert.equal(input.op, 'submit');
      reply(response, 200, { sequence: '7' }, { 'PawTalk-Attachments': '1' });
      return true;
    }, undefined, {}, true, false, header);
    const mailbox = await legacy.open();
    assert.equal(mailbox.supportsAttachments, false);
    await assert.rejects(mailbox.reserveAttachment(attachmentReservation), denied);
    await assert.rejects(mailbox.submitWithAttachments(attachedDestination), denied);
    await assert.rejects(mailbox.submit(attachedDestination), invalid);
    assert.equal(await mailbox.submit(destination), '7');
    assert.equal(mailbox.supportsAttachments, false);
    assert.deepEqual(legacy.seen.map(operation => operation.op), ['begin', 'finish', 'submit']);
  }
  const receiver = await fixture(t, undefined, undefined, { scopes: 8 }, true, false, '1');
  const readOnly = await receiver.open();
  await assert.rejects(readOnly.reserveAttachment(attachmentReservation), denied);
  await assert.rejects(readOnly.submitWithAttachments(attachedDestination), denied);
  assert.deepEqual(receiver.seen.map(operation => operation.op), ['begin', 'finish']);

  const ready = await fixture(t, undefined, undefined, {}, true, false, '1');
  const mailbox = await ready.open();
  for (const ciphertextBytes of [0, -1, 2.5, Number.MAX_SAFE_INTEGER + 1]) {
    await assert.rejects(mailbox.reserveAttachment({ ...attachmentReservation, ciphertextBytes }), invalid);
  }
  await assert.rejects(mailbox.reserveAttachment({ ...attachmentReservation, requestId: hexId('0') }), invalid);
  await assert.rejects(mailbox.reserveAttachment({ ...attachmentReservation, digest: 'bad' }), invalid);
  await assert.rejects(mailbox.reserveAttachment({ ...attachmentReservation, ciphertext: bytes }), invalid);
  for (const attachmentIds of [[], Array(33).fill(hexId('2')), [hexId('2'), hexId('2')], [hexId('0')], [hexId('A')]]) {
    await assert.rejects(mailbox.submitWithAttachments({ ...attachedDestination, attachmentIds }), invalid);
  }
  await assert.rejects(mailbox.submitWithAttachments(attachedDestination, {
    beforeSend() { throw Object.assign(new Error('local authorization ended'), denied); },
  }), denied);
  assert.deepEqual(ready.seen.map(operation => operation.op), ['begin', 'finish']);
});

test('attachment protocol rejects malformed reservations and preserves ordinary Relay denial semantics', async t => {
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op === 'reserveAttachment') reply(response, 200, { objectId: hexId('0'), state: 'published' });
    else if (input.op === 'submitWithAttachments') reply(response, 403, { error: 'denied' });
    else return false;
    return true;
  }, undefined, {}, true, false, '1');
  const mailbox = await relay.open();
  await assert.rejects(mailbox.submitWithAttachments(attachedDestination), denied);
  await assert.rejects(mailbox.reserveAttachment(attachmentReservation), protocol);
  await assert.rejects(mailbox.submit(destination), closed);
  assert.deepEqual(relay.seen.map(operation => operation.op), ['begin', 'finish', 'submitWithAttachments', 'reserveAttachment']);
});

const objectId = hexId('2');

test('attachment reference operations are separately negotiated and use the authenticated Relay identity', async t => {
  const reference = { objectId, routeRevision: 11, expiresAtMs: destination.expiresAtMs };
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op === 'reserveAttachmentV2') {
      assert.deepEqual(input, { op: input.op, ...attachmentReservation,
        ...(Object.hasOwn(input, 'routeRevision') && { routeRevision: input.routeRevision }) });
      reply(response, 200, { objectId, state: 'reserved', routeRevision: 11 });
    } else {
      assert.deepEqual(input, { op: 'fetchAttachmentReference', ...address, objectId });
      reply(response, 200, reference);
    }
    return true;
  }, undefined, {}, true, false, '1', undefined, '1', '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsAttachmentReferences, true);
  assert.deepEqual(await mailbox.reserveAttachmentV2(attachmentReservation), { objectId, state: 'reserved', routeRevision: 11 });
  assert.deepEqual(await mailbox.reserveAttachmentV2({ ...attachmentReservation, routeRevision: 11 }),
    { objectId, state: 'reserved', routeRevision: 11 });
  await assert.rejects(mailbox.reserveAttachment({ ...attachmentReservation, routeRevision: 11 }),
    { code: 'DM_RELAY_MAILBOX_INVALID' });
  assert.deepEqual(await mailbox.fetchAttachmentReference({ ...address, objectId }), { ...reference,
    relayId: relay.expected.relayId, generationId: relay.expected.generationId });
  await assert.rejects(mailbox.reserveAttachmentV2({ ...attachmentReservation, routeRevision: 12 }),
    { code: 'DM_RELAY_MAILBOX_PROTOCOL' });
  for (const referenceHeader of [undefined, ['1', '1']]) {
    const legacy = await fixture(t, undefined, undefined, {}, true, false, '1', undefined, '1', referenceHeader);
    const old = await legacy.open();
    assert.equal(old.supportsAttachmentReferences, false);
    await assert.rejects(old.reserveAttachmentV2(attachmentReservation), denied);
    await assert.rejects(old.fetchAttachmentReference({ ...address, objectId }), denied);
    assert.deepEqual(legacy.seen.map(operation => operation.op), ['begin', 'finish']);
  }
});

function attachmentReplyHeaders(size, offset = 0) {
  return { 'Content-Type': 'application/octet-stream', 'Content-Length': String(size - offset),
    'PawTalk-Attachment-Size': String(size), 'PawTalk-Attachment-Offset': String(offset) };
}

test('raw upload and byte-offset download share the pinned socket and serialize the awaited consumer', async t => {
  const ciphertext = Buffer.alloc(384 * 1024 + 11, 0xf0);
  ciphertext.set([1, 2, 3], ciphertext.length - 3);
  const offset = 61;
  let uploaded;
  const relay = await fixture(t, (input, response) => {
    if (input.op !== 'fetchAttachment') return false;
    assert.deepEqual(input, { op: 'fetchAttachment', objectId, ...address, offset });
    response.writeHead(200, attachmentReplyHeaders(ciphertext.length, offset));
    response.end(ciphertext.subarray(offset));
    return true;
  }, undefined, {}, true, false, '1', async (request, response, reply) => {
    request.resume();
    const chunks = [];
    request.on('data', chunk => chunks.push(chunk));
    response.writeContinue();
    await once(request, 'end');
    uploaded = Buffer.concat(chunks);
    reply(response, 200, { objectId, state: 'published' });
  });
  const mailbox = await relay.open();
  let handoffs = 0;
  const upload = await mailbox.uploadAttachment({ objectId, ciphertextBytes: ciphertext.length,
    source: Readable.from([ciphertext.subarray(0, 17), ciphertext.subarray(17)]) }, {
    async withSend(handoff) {
      assert.equal(relay.seen.length, 2 + handoffs);
      handoffs++;
      handoff();
    },
  });
  assert.deepEqual(upload, { objectId, state: 'published' });
  assert.equal(handoffs, 2);
  assert.deepEqual(uploaded, ciphertext);
  const chunks = [];
  let activeConsumers = 0;
  const download = mailbox.downloadAttachment({ ...address, objectId, offset, ciphertextBytes: ciphertext.length,
    async consume(chunk, signal) {
      assert.equal(signal.aborted, false);
      assert.ok(chunk.length > 0 && chunk.length <= 64 * 1024);
      assert.equal(++activeConsumers, 1);
      assert.equal(relay.seen.at(-1).op, 'fetchAttachment');
      await delay(1);
      chunks.push(Buffer.from(chunk));
      activeConsumers--;
    } });
  const submission = mailbox.submit(destination);
  assert.deepEqual(await download, { ciphertextBytes: ciphertext.length, offset, receivedBytes: ciphertext.length - offset });
  assert.equal(await submission, '9223372036854775807');
  assert.deepEqual(Buffer.concat(chunks), ciphertext.subarray(offset));
  assert.deepEqual(relay.seen.slice(2).map(operation => operation.op), ['uploadAttachment', 'fetchAttachment', 'submit']);
  assert.deepEqual(relay.counts(), { connects: 1, tlsOpened: 1, signingCalls: 1, maxActive: 1 });
});

test('attachment progress, PATCH chunks and publication use one pinned authenticated connection', async t => {
  let offset = 0;
  let state = 'reserved';
  const progress = () => ({ objectId, state, offset });
  const relay = await fixture(t, (input, response, reply) => {
    assert.deepEqual(input, { op: input.op, objectId });
    if (input.op === 'finishAttachmentUpload') {
      assert.equal(offset, bytes.length);
      state = 'published';
    } else {
      assert.equal(input.op, 'attachmentUploadOffset');
    }
    reply(response, 200, progress());
    return true;
  }, undefined, {}, true, false, '1', async (request, response, reply) => {
    assert.equal(request.method, 'PATCH');
    assert.equal(request.headers['pawtalk-attachment-offset'], String(offset));
    assert.equal(request.headers['content-length'], '2');
    assert.equal(request.headers['transfer-encoding'], undefined);
    response.writeContinue();
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    assert.deepEqual(Buffer.concat(chunks), bytes.subarray(offset, offset + 2));
    offset += 2;
    reply(response, 200, progress());
  }, '1');
  const mailbox = await relay.open();
  const input = { objectId, ciphertextBytes: bytes.length };
  assert.equal(mailbox.supportsAttachmentResume, true);
  assert.deepEqual(await mailbox.attachmentUploadOffset(input), { objectId, state: 'reserved', offset: 0 });
  for (const start of [0, 2]) {
    assert.deepEqual(await mailbox.uploadAttachmentChunk({
      ...input, offset: start, length: 2, source: Readable.from([bytes.subarray(start, start + 2)]),
    }), { objectId, state: 'reserved', offset: start + 2 });
  }
  let handoffs = 0;
  assert.deepEqual(await mailbox.finishAttachmentUpload(input, {
    withSend(handoff) { handoffs++; handoff(); },
  }), { objectId, state: 'published', offset: bytes.length });
  assert.equal(handoffs, 1);
  assert.deepEqual(await mailbox.attachmentUploadOffset(input), { objectId, state: 'published', offset: bytes.length });
  assert.deepEqual(relay.seen.map(operation => operation.op), [
    'begin', 'finish', 'attachmentUploadOffset', 'uploadAttachmentChunk', 'uploadAttachmentChunk',
    'finishAttachmentUpload', 'attachmentUploadOffset',
  ]);
  assert.deepEqual(relay.counts(), { connects: 1, tlsOpened: 1, signingCalls: 1, maxActive: 1 });
});

test('a local authority change while waiting for 100 Continue prevents PATCH body reads', async t => {
  let allowed = true;
  let checks = 0;
  let reads = 0;
  let received = 0;
  const headers = Promise.withResolvers();
  const relay = await fixture(t, undefined, undefined, {}, true, false, '1', async (request, response) => {
    request.on('data', chunk => { received += chunk.length; });
    request.on('close', headers.resolve);
    allowed = false;
    response.writeContinue();
  }, '1');
  const mailbox = await relay.open();
  const source = new Readable({ read() { reads++; this.push(Buffer.of(7)); this.push(null); } });
  await assert.rejects(mailbox.uploadAttachmentChunk({ objectId, offset: 0, length: 1, ciphertextBytes: 1, source }, {
    withSend(start) {
      checks++;
      if (!allowed) throw Object.assign(new Error('Synthetic local revocation'), denied);
      start();
    },
  }), denied);
  await headers.promise;
  source.destroy();
  assert.equal(checks, 2);
  assert.equal(reads, 0);
  assert.equal(received, 0);
});

test('attachment resume needs both exact headers, send scope and locally valid inputs', async t => {
  const input = { objectId, ciphertextBytes: bytes.length };
  const source = new Readable({ read() { assert.fail('local rejection must not read ciphertext'); } });
  const chunk = { ...input, offset: 0, length: bytes.length, source };
  for (const [attachment, resume, scopes] of [
    [undefined, '1', 12], ['1', undefined, 12], ['1', '01', 12], ['1', ['1', '1'], 12], ['1', '1', 8],
  ]) {
    const relay = await fixture(t, undefined, undefined, { scopes }, true, false, attachment, undefined, resume);
    const mailbox = await relay.open();
    assert.equal(mailbox.supportsAttachmentResume, scopes === 8);
    await assert.rejects(mailbox.attachmentUploadOffset(input), denied);
    await assert.rejects(mailbox.uploadAttachmentChunk(chunk), denied);
    await assert.rejects(mailbox.finishAttachmentUpload(input), denied);
    assert.deepEqual(relay.seen.map(operation => operation.op), ['begin', 'finish']);
  }
  const relay = await fixture(t, undefined, undefined, {}, true, false, '1', undefined, '1');
  const mailbox = await relay.open();
  for (const change of [
    { offset: -1 }, { offset: 0.1 }, { offset: bytes.length }, { length: 0 },
    { length: bytes.length + 1 }, { ciphertextBytes: 2 ** 21, length: 2 ** 20 + 1 }, { source: bytes },
  ]) {
    await assert.rejects(mailbox.uploadAttachmentChunk({ ...chunk, ...change }), invalid);
  }
  await assert.rejects(mailbox.attachmentUploadOffset({ ...input, offset: 0 }), invalid);
  await assert.rejects(mailbox.finishAttachmentUpload({ ...input, ciphertextBytes: 0 }), invalid);
  await assert.rejects(mailbox.uploadAttachmentChunk(chunk, { signal: AbortSignal.abort() }), closed);
  assert.deepEqual(relay.seen.map(operation => operation.op), ['begin', 'finish']);
});

test('attachment resume rejects mismatched progress and closes the pinned connection', async t => {
  const input = { objectId, ciphertextBytes: bytes.length };
  for (const [op, result] of [
    ['attachmentUploadOffset', { objectId, state: 'published', offset: 2 }],
    ['attachmentUploadOffset', { objectId: hexId('3'), state: 'reserved', offset: 0 }],
    ['attachmentUploadOffset', { objectId, state: 'reserved', offset: bytes.length + 1 }],
    ['attachmentUploadOffset', { objectId, state: 'reserved', offset: 0, unexpected: true }],
    ['finishAttachmentUpload', { objectId, state: 'reserved', offset: bytes.length }],
    ['uploadAttachmentChunk', { objectId, state: 'reserved', offset: bytes.length - 1 }],
    ['uploadAttachmentChunk', { objectId, state: 'published', offset: bytes.length }],
  ]) {
    const relay = await fixture(t, (_input, response, reply) => {
      reply(response, 200, result);
      return true;
    }, undefined, {}, true, false, '1', async (request, response, reply) => {
      response.writeContinue();
      request.resume();
      await once(request, 'end');
      reply(response, 200, result);
    }, '1');
    const mailbox = await relay.open();
    const argument = op === 'uploadAttachmentChunk'
      ? { ...input, offset: 0, length: bytes.length, source: Readable.from([bytes]) } : input;
    await assert.rejects(mailbox[op](argument), protocol);
    await assert.rejects(mailbox.submit(destination), closed);
    assert.deepEqual(relay.seen.map(operation => operation.op), ['begin', 'finish', op]);
  }
});

test('an upload replay or early denial never opens the ciphertext source', async t => {
  for (const [status, body, expected] of [
    [200, { objectId, state: 'published' }],
    [403, { error: 'denied' }, denied],
    [503, { error: 'unavailable' }, { code: 'DM_RELAY_MAILBOX_BUSY' }],
    [200, { objectId: hexId('3'), state: 'published' }, protocol],
  ]) {
    const relay = await fixture(t, undefined, undefined, {}, true, false, '1', (_request, response, reply) => {
      reply(response, status, body, { Connection: 'close' });
    });
    const mailbox = await relay.open();
    let reads = 0;
    const source = new Readable({ read() { reads++; this.push(bytes); this.push(null); } });
    const upload = mailbox.uploadAttachment({ objectId, ciphertextBytes: bytes.length, source });
    if (expected) await assert.rejects(upload, expected);
    else assert.deepEqual(await upload, body);
    assert.equal(reads, 0);
    assert.deepEqual(relay.seen.at(-1), { op: 'uploadAttachment', objectId, length: String(bytes.length) });
  }
});

test('raw transfer requires capability, exact scope, a useful offset and a current local guard', async t => {
  for (const [header, scopes, canUpload, canDownload] of [[undefined, 12, false, false], ['1', 4, true, false], ['1', 8, false, true]]) {
    const relay = await fixture(t, undefined, undefined, { scopes }, true, false, header);
    const mailbox = await relay.open();
    const source = new Readable({ read() { assert.fail('local denial must not read the source'); } });
    const upload = { objectId, ciphertextBytes: bytes.length, source };
    const download = { ...address, objectId, offset: 0, ciphertextBytes: bytes.length,
      consume() { assert.fail('local denial must not write the sink'); } };
    const beforeSend = () => { throw Object.assign(new Error('local authorization ended'), denied); };
    await assert.rejects(mailbox.uploadAttachment(upload, beforeSend), denied);
    await assert.rejects(mailbox.downloadAttachment(download, beforeSend), denied);
    if (canUpload) await assert.rejects(mailbox.uploadAttachment({ ...upload, source: bytes }), invalid);
    if (canDownload) await assert.rejects(mailbox.downloadAttachment({ ...download, offset: bytes.length }), invalid);
    assert.deepEqual(relay.seen.map(operation => operation.op), ['begin', 'finish']);
  }
});

test('a busy binary download keeps its authenticated socket available for ordinary text', async t => {
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op !== 'fetchAttachment') return false;
    reply(response, 503, { error: 'unavailable' });
    return true;
  }, undefined, {}, true, false, '1');
  const mailbox = await relay.open();
  await assert.rejects(mailbox.downloadAttachment({ ...address, objectId, offset: 0, ciphertextBytes: bytes.length,
    consume() { assert.fail('busy response must not be streamed'); } }), { code: 'DM_RELAY_MAILBOX_BUSY' });
  assert.equal(await mailbox.submit(destination), '9223372036854775807');
  assert.equal(relay.counts().connects, 1);
});

test('invalid or duplicate binary framing fails before any ciphertext reaches the consumer', async t => {
  for (const extra of [
    { 'PawTalk-Attachment-Size': ['4', '4'] }, { 'PawTalk-Attachment-Offset': '1' },
    { 'Content-Encoding': 'identity' }, { 'Content-Type': ['application/octet-stream', 'application/octet-stream'] },
    { 'Content-Length': '3' },
  ]) {
    const relay = await fixture(t, (_input, response) => {
      response.writeHead(200, { ...attachmentReplyHeaders(bytes.length), ...extra });
      response.end(bytes);
      return true;
    }, undefined, {}, true, false, '1');
    const mailbox = await relay.open();
    await assert.rejects(mailbox.downloadAttachment({ ...address, objectId, offset: 0, ciphertextBytes: bytes.length,
      consume() { assert.fail('invalid response must not be streamed'); } }), protocol);
    await assert.rejects(mailbox.submit(destination), closed);
  }
});

test('a truncated download fails instead of completing the attachment', async t => {
  const relay = await fixture(t, (_input, response) => {
    response.writeHead(200, { ...attachmentReplyHeaders(bytes.length), Connection: 'close' });
    response.end(bytes.subarray(0, 2));
    return true;
  }, undefined, {}, true, false, '1');
  const mailbox = await relay.open();
  const chunks = [];
  await assert.rejects(mailbox.downloadAttachment({ ...address, objectId, offset: 0, ciphertextBytes: bytes.length,
    consume(chunk) { chunks.push(Buffer.from(chunk)); } }), closed);
  assert.deepEqual(Buffer.concat(chunks), bytes.subarray(0, 2));
  await assert.rejects(mailbox.submit(destination), closed);
});

test('short and overlong local upload streams never send a complete request body', async t => {
  for (const chunks of [[bytes.subarray(0, 2)], [bytes, Buffer.of(9)]]) {
    let observedLength = 0;
    let requestClosed;
    const didClose = new Promise(resolve => { requestClosed = resolve; });
    const relay = await fixture(t, undefined, undefined, {}, true, false, '1', async (request, response) => {
      request.on('data', chunk => { observedLength += chunk.length; });
      response.writeContinue();
      await once(request, 'close').catch(error => assert.equal(error.code, 'ECONNRESET'));
      assert.equal(request.complete, false);
      requestClosed();
    });
    const mailbox = await relay.open();
    await assert.rejects(mailbox.uploadAttachment({ objectId, ciphertextBytes: bytes.length, source: Readable.from(chunks) }), invalid);
    await didClose;
    assert.ok(observedLength < bytes.length);
    await assert.rejects(mailbox.submit(destination), closed);
  }
});

test('the transfer signal aborts a download with a pending consumer and stops subsequent writes', async t => {
  const ciphertext = Buffer.alloc(256 * 1024, 4);
  const relay = await fixture(t, (_input, response) => {
    response.writeHead(200, attachmentReplyHeaders(ciphertext.length));
    response.end(ciphertext);
    return true;
  }, undefined, {}, true, false, '1');
  const mailbox = await relay.open();
  const controller = new AbortController();
  let consumed = 0;
  let release;
  let entering;
  const entered = new Promise(resolve => { entering = resolve; });
  const consume = async (_chunk, signal) => {
    consumed++;
    entering(signal);
    await new Promise(resolve => { release = resolve; });
  };
  const transfer = mailbox.downloadAttachment({ ...address, objectId, offset: 0, ciphertextBytes: ciphertext.length,
    consume }, { signal: controller.signal });
  const signal = await entered;
  controller.abort();
  await assert.rejects(transfer, closed);
  assert.equal(signal.aborted, true);
  release();
  await assert.rejects(mailbox.submit(destination), closed);
  assert.equal(consumed, 1);
});

const friendRequest = {
  recipientId: destination.recipientId,
  requestId: address.envelopeId,
  friendCode: Buffer.alloc(32, 6).toString('base64url'),
  expiresAtMs: destination.expiresAtMs,
  ciphertext: bytes,
};
const friendReference = { senderId: address.senderId, requestId: address.envelopeId };

test('friend request submission and fetch use exact fields on the authenticated mailbox', async t => {
  const expiry = friendRequest.expiresAtMs - 1000;
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op === 'submitFriend') reply(response, 200, { sequence: '9223372036854775807', expiresAtMs: expiry });
    else if (input.op === 'fetchFriend') reply(response, 200, { ciphertext: bytes.toString('base64'), expiresAtMs: expiry });
    else return false;
    return true;
  }, undefined, { scopes: 3 });
  const mailbox = await relay.open();
  const source = Buffer.from(bytes);
  const accepted = mailbox.submitFriendRequest({ ...friendRequest, ciphertext: source, senderId: hexId('0') });
  source.fill(0);
  assert.deepEqual(await accepted, { sequence: '9223372036854775807', expiresAtMs: expiry });
  assert.deepEqual(await mailbox.fetchFriendRequest(friendReference), { ciphertext: bytes, expiresAtMs: expiry });
  assert.deepEqual(relay.seen.slice(2), [
    { op: 'submitFriend', ...friendRequest, ciphertext: bytes.toString('base64') },
    { op: 'fetchFriend', ...friendReference },
  ]);
  assert.deepEqual(relay.counts(), { connects: 1, tlsOpened: 1, signingCalls: 1, maxActive: 1 });
});

test('friend request scope, target, and bearer validation precede any network send', async t => {
  const sender = await fixture(t, undefined, undefined, { scopes: 1 });
  const outbound = await sender.open();
  await assert.rejects(outbound.fetchFriendRequest(friendReference), denied);
  await assert.rejects(outbound.pendingFriendRequests(), denied);
  await assert.rejects(outbound.issueFriendCode(hexId('9')), denied);
  await assert.rejects(outbound.revokeFriendCode(hexId('9')), denied);
  for (const input of [
    { ...friendRequest, friendCode: 'A'.repeat(42) + 'B' },
    { ...friendRequest, recipientId: sender.expected.profileId },
    { ...friendRequest, requestId: 'invalid' },
  ]) await assert.rejects(outbound.submitFriendRequest(input), invalid);
  assert.deepEqual(sender.seen.map(({ op }) => op), ['begin', 'finish']);

  const receiver = await fixture(t, undefined, undefined, { scopes: 2 });
  const inbound = await receiver.open();
  await assert.rejects(inbound.submitFriendRequest(friendRequest), denied);
  await assert.rejects(inbound.fetchFriendRequest({ ...friendReference, senderId: receiver.expected.profileId }), invalid);
  await assert.rejects(inbound.pendingFriendRequests('invalid'), invalid);
  await assert.rejects(inbound.pendingFriendRequests(null, { beforeSend: true }), invalid);
  await assert.rejects(inbound.issueFriendCode(hexId('A')), invalid);
  await assert.rejects(inbound.issueFriendCode(hexId('9'), { beforeSend: true }), invalid);
  await assert.rejects(inbound.issueFriendCode(hexId('9'), { signal: AbortSignal.abort() }), closed);
  await assert.rejects(inbound.revokeFriendCode(hexId('A')), invalid);
  await assert.rejects(inbound.revokeFriendCode(hexId('9'), { beforeSend: true }), invalid);
  await assert.rejects(inbound.revokeFriendCode(hexId('9'), { signal: AbortSignal.abort() }), closed);
  assert.deepEqual(receiver.seen.map(({ op }) => op), ['begin', 'finish']);
});

function friendSenderFacts() {
  const proof = signalProof(friendReference.senderId, address.senderDeviceId, hexId('7'));
  const deviceKey = Buffer.alloc(32, 3).toString('base64url');
  return {
    proof,
    roster: {
      version: 2,
      root: Buffer.alloc(32, 4).toString('base64url'),
      approval: {
        writerDevice: proof.deviceId, writerKey: deviceKey, afterRevision: 0, afterDigest: '',
        formerAuthority: '', validUntilMs: friendRequest.expiresAtMs, signature,
      },
      record: {
        revision: 1, predecessor: '', expiresAtMs: friendRequest.expiresAtMs,
        devices: [{ deviceId: proof.deviceId, deviceKey }], signature,
      },
    },
  };
}

function renewedFriendSenderFacts() {
  const { proof, roster: previousRoster } = friendSenderFacts();
  const roster = {
    ...previousRoster,
    record: { ...previousRoster.record, revision: 2, predecessor: proof.rosterHead },
  };
  return { proof, roster, previousRoster, verifiedAtMs: previousRoster.record.expiresAtMs - 500 };
}

test('addressed friend request snapshots its device proof and receives separate public sender facts', async t => {
  const facts = friendSenderFacts();
  const acceptance = { sequence: '7', expiresAtMs: friendRequest.expiresAtMs - 500 };
  const relay = await fixture(t, (input, response, reply) => {
    switch (input.op) {
      case 'submitDeviceFriend':
        reply(response, 200, acceptance);
        return true;
      case 'getFriendIdentity':
        reply(response, 200, facts);
        return true;
      default:
        return false;
    }
  }, undefined, { scopes: 3 });
  const mailbox = await relay.open();
  const { profileId, deviceId, rosterHead } = relay.expected;
  const senderProof = signalProof(profileId, deviceId, rosterHead);
  const { signalPublicKey, signature: senderSignature } = senderProof;
  const recipientDeviceId = destination.recipientDeviceId;
  const ciphertext = Buffer.from(bytes);
  const accepted = mailbox.submitDeviceFriendRequest({ ...friendRequest, recipientDeviceId, ciphertext, senderProof }, {
    withSend(start) {
      senderProof.signalPublicKey = 'mutated';
      senderProof.rosterHead = 'mutated';
      ciphertext.fill(0);
      start();
    },
  });
  assert.deepEqual(await accepted, acceptance);
  const sender = await mailbox.fetchFriendRequestSender(friendReference);
  assert.deepEqual(sender, facts);
  assert.throws(() => { sender.roster.record.devices[0].deviceKey = 'mutated'; }, TypeError);
  assert.deepEqual(relay.seen.slice(2), [
    { op: 'submitDeviceFriend', ...friendRequest, recipientDeviceId, ciphertext: bytes.toString('base64'),
      rosterHead, signalPublicKey, signature: senderSignature },
    { op: 'getFriendIdentity', ...friendReference },
  ]);
  assert.deepEqual(relay.counts(), { connects: 1, tlsOpened: 1, signingCalls: 1, maxActive: 1 });
});

test('qualified decision-head Relay requires and sends the exact request commitment', async t => {
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op !== 'submitDeviceFriend') return false;
    reply(response, 200, { sequence: '7', expiresAtMs: friendRequest.expiresAtMs - 500 });
    return true;
  }, undefined, { scopes: 1, relayStorageHeader: 'persistent', preacceptEventsHeader: '1',
    preacceptControlHeader: '1', decisionHeadHeader: '1' });
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsDecisionHead, true);
  const { profileId, deviceId, rosterHead } = relay.expected;
  const submission = { ...friendRequest, recipientDeviceId: destination.recipientDeviceId,
    ciphertext: Buffer.from(bytes), senderProof: signalProof(profileId, deviceId, rosterHead) };
  await assert.rejects(mailbox.submitDeviceFriendRequest(submission), invalid);
  const commitment = Object.freeze({ version: 1, requestId: friendRequest.requestId });
  await mailbox.submitDeviceFriendRequest({ ...submission, requestCommitment: commitment });
  assert.deepEqual(relay.seen.at(-1).requestCommitment, commitment);
  const unqualified = await fixture(t, undefined, undefined, { scopes: 1, decisionHeadHeader: '1' });
  const legacy = await unqualified.open();
  assert.equal(legacy.supportsDecisionHead, false);
  await assert.rejects(legacy.submitDeviceFriendRequest({ ...submission, requestCommitment: commitment }), invalid);
});

test('F8 submit Host observation cannot open recipient operations', async t => {
  const capabilities = { scopes: 1, relayStorageHeader: 'persistent',
    decisionHostHeader: '1', decisionV7HolderLeaseHeader: '1' };
  const artifact = { schema: 4, scope: {}, head: {}, decision: {
    requesterId: hexId('3'), requestId: hexId('a'), friendRequestDigest: hexId('b') },
  clientNonce: hexId('c'), expiresAtMs: 2000, issuerKeyId: hexId('d'), signature: 'unverified',
  lineage: { predecessorHead: { revision: 1, operation: hexId('1'), digest: hexId('2') },
    transitionHead: { revision: 2, operation: hexId('3'), digest: hexId('4') },
    approvalDigest: hexId('5') } };
  const relay = await fixture(t, (sent, response, reply) => {
    if (sent.op !== 'observeFriendDecisionHost') return false;
    reply(response, 200, { hostAttestation: artifact });
    return true;
  }, undefined, capabilities);
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsDecisionV8SubmitObservation, true);
  const input = { requesterId: relay.expected.profileId, requestId: artifact.decision.requestId,
    digest: artifact.decision.friendRequestDigest, clientNonce: artifact.clientNonce };
  artifact.decision.requesterId = input.requesterId;
  assert.deepEqual(await mailbox.observeFriendDecisionHostSubmitV8(input), artifact);
  await assert.rejects(mailbox.observeFriendDecisionHost(input), denied);
  await assert.rejects(mailbox.observeFriendDecisionHostSubmitV8({ ...input,
    requesterId: hexId('f') }), invalid);
  const recipientArtifact = { ...artifact, decision: { ...artifact.decision,
    requesterId: hexId('f') } };
  const recipientRelay = await fixture(t, (sent, response, reply) => {
    if (sent.op !== 'observeFriendDecisionHost') return false;
    reply(response, 200, { hostAttestation: recipientArtifact });
    return true;
  }, undefined, { ...capabilities, scopes: 2 });
  const recipientMailbox = await recipientRelay.open();
  recipientArtifact.decision.recipientId = recipientRelay.expected.profileId;
  const recipientInput = { ...input, requesterId: recipientArtifact.decision.requesterId };
  assert.deepEqual(await recipientMailbox.observeFriendDecisionHostReceiveV8(recipientInput),
    recipientArtifact);
  await assert.rejects(recipientMailbox.observeFriendDecisionHostSubmitV8(recipientInput), denied);
  await assert.rejects(recipientMailbox.observeFriendDecisionHost(recipientInput), denied);
});

test('decision Host observation is gated and returns an untrusted exact artifact', async t => {
  const input = { requesterId: friendReference.senderId, requestId: friendReference.requestId,
    digest: hexId('a'), clientNonce: hexId('b') };
  let artifact = { schema: 1, scope: {}, head: {}, decision: {}, clientNonce: input.clientNonce,
    expiresAtMs: 2000, issuerKeyId: hexId('c'), signature: 'unverified' };
  const relay = await fixture(t, (sent, response, reply) => {
    if (sent.op !== 'observeFriendDecisionHost') return false;
    reply(response, 200, { hostAttestation: artifact });
    return true;
  }, undefined, { scopes: 2, relayStorageHeader: 'persistent', preacceptEventsHeader: '1',
    preacceptControlHeader: '1', decisionHeadHeader: '1', decisionHostHeader: '1' });
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsDecisionHost, true);
  assert.deepEqual(await mailbox.observeFriendDecisionHost(input), artifact);
  assert.deepEqual(relay.seen.at(-1), { op: 'observeFriendDecisionHost', ...input });
  const lineage = { predecessorHead: { revision: 1, operation: hexId('1'), digest: hexId('2') },
    transitionHead: { revision: 2, operation: hexId('3'), digest: hexId('4') },
    approvalDigest: hexId('5') };
  const v7 = { ...artifact, schema: 3, lineage };
  artifact = v7;
  assert.deepEqual(await mailbox.observeFriendDecisionHost(input), v7);
  artifact = { ...v7, lineage: { ...lineage, unexpected: true } };
  await assert.rejects(mailbox.observeFriendDecisionHost(input), protocol);
  artifact = v7;
  await assert.rejects(mailbox.observeFriendDecisionHost({ ...input, clientNonce: 'bad' }), invalid);
  const unqualified = await fixture(t, undefined, undefined, { scopes: 2,
    decisionHostHeader: '1' });
  const legacy = await unqualified.open();
  assert.equal(legacy.supportsDecisionHost, false);
  await assert.rejects(legacy.observeFriendDecisionHost(input), denied);
});

test('decision genesis uses only the qualified exact recipient mailbox', async t => {
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op !== 'confirmFriendDecisionGenesis') return false;
    reply(response, 200, { ok: true });
    return true;
  }, undefined, { scopes: 2, relayStorageHeader: 'persistent', preacceptEventsHeader: '1',
    preacceptControlHeader: '1', decisionHeadHeader: '1' });
  const mailbox = await relay.open();
  const genesis = { version: 1, scope: { localProfileId: relay.expected.profileId,
    peerProfileId: friendReference.senderId, requestId: friendReference.requestId,
    requestDigest: hexId('a') }, holderDeviceId: relay.expected.deviceId,
    holderDeviceKey: Buffer.alloc(32, 1).toString('base64url'), rosterHead: relay.expected.rosterHead,
    issuedAtMs: 1000, expiresAtMs: 2000, signature: Buffer.alloc(64, 2).toString('base64url') };
  const input = { requesterId: friendReference.senderId, requestId: friendReference.requestId,
    decisionGenesis: genesis };
  assert.equal(await mailbox.confirmFriendDecisionGenesis(input), true);
  assert.deepEqual(relay.seen.at(-1), { op: 'confirmFriendDecisionGenesis', ...input });
  await assert.rejects(mailbox.confirmFriendDecisionGenesis({ ...input,
    decisionGenesis: { ...genesis, holderDeviceId: hexId('f') } }), invalid);
  const legacyRelay = await fixture(t, undefined, undefined, { scopes: 2 });
  await assert.rejects((await legacyRelay.open()).confirmFriendDecisionGenesis(input), denied);
});

test('decision transfer can only be submitted by the qualified current holder mailbox', async t => {
  const relay = await fixture(t, (input, response, reply) => {
    if (!['beginFriendDecisionTransfer', 'confirmFriendDecisionTransfer'].includes(input.op)) return false;
    reply(response, 200, { ok: true });
    return true;
  }, undefined, { scopes: 2, relayStorageHeader: 'persistent', preacceptEventsHeader: '1',
    preacceptControlHeader: '1', decisionHeadHeader: '1' });
  const mailbox = await relay.open();
  const intent = { version: 1, scope: { localProfileId: relay.expected.profileId,
    peerProfileId: friendReference.senderId, requestId: friendReference.requestId,
    requestDigest: hexId('a') }, fromEpoch: 1, toEpoch: 2,
  fromDeviceId: relay.expected.deviceId, toDeviceId: hexId('b'),
  toDeviceKey: Buffer.alloc(32, 1).toString('base64url'), rosterHead: relay.expected.rosterHead,
  predecessor: hexId('c'), issuedAtMs: 1000, expiresAtMs: 2000,
  signature: Buffer.alloc(64, 2).toString('base64url') };
  const input = { requesterId: friendReference.senderId, requestId: friendReference.requestId,
    decisionTransfer: intent };
  assert.equal(await mailbox.beginFriendDecisionTransfer(input), true);
  assert.deepEqual(relay.seen.at(-1), { op: 'beginFriendDecisionTransfer', ...input });
  const confirmation = { version: 1, scope: intent.scope, transferDigest: hexId('d'),
    requesterAckDigest: hexId('e'), deviceId: relay.expected.deviceId,
    issuedAtMs: 1100, signature: Buffer.alloc(64, 3).toString('base64url') };
  const ack = { version: 1, kind: 'handoff-ack', requestId: input.requestId,
    requestDigest: intent.scope.requestDigest, intentDigest: hexId('d'), fromEpoch: 1, toEpoch: 2,
    fromDeviceId: intent.fromDeviceId, toDeviceId: intent.toDeviceId,
    predecessor: intent.predecessor, issuedAtMs: 1050,
    signature: Buffer.alloc(64, 4).toString('base64url') };
  const confirmInput = { ...input, decisionAck: ack, decisionConfirmation: confirmation };
  assert.equal(await mailbox.confirmFriendDecisionTransfer(confirmInput), true);
  assert.deepEqual(relay.seen.at(-1), { op: 'confirmFriendDecisionTransfer', ...confirmInput });
  await assert.rejects(mailbox.confirmFriendDecisionTransfer({ ...confirmInput,
    decisionConfirmation: { ...confirmation, deviceId: hexId('f') } }), invalid);
  await assert.rejects(mailbox.beginFriendDecisionTransfer({ ...input,
    decisionTransfer: { ...intent, fromDeviceId: hexId('f') } }), invalid);
  const legacyRelay = await fixture(t, undefined, undefined, { scopes: 2 });
  await assert.rejects((await legacyRelay.open()).beginFriendDecisionTransfer(input), denied);
  await assert.rejects((await legacyRelay.open()).confirmFriendDecisionTransfer(confirmInput), denied);
  const requester = await fixture(t, (sent, response, reply) => {
    if (sent.op !== 'ackFriendDecisionTransfer') return false;
    reply(response, 200, { ok: true });
    return true;
  }, undefined, { scopes: 1, relayStorageHeader: 'persistent', preacceptEventsHeader: '1',
    preacceptControlHeader: '1', decisionHeadHeader: '1' });
  const requesterMailbox = await requester.open();
  const requesterIntent = { ...intent, scope: { ...intent.scope, peerProfileId: requester.expected.profileId } };
  const requesterInput = { requesterId: requester.expected.profileId, requestId: input.requestId,
    decisionTransfer: requesterIntent, decisionAck: ack };
  assert.equal(await requesterMailbox.ackFriendDecisionTransfer(requesterInput), true);
  assert.deepEqual(requester.seen.at(-1), { op: 'ackFriendDecisionTransfer', ...requesterInput });
  await assert.rejects(requesterMailbox.ackFriendDecisionTransfer({ ...requesterInput,
    requesterId: hexId('f') }), invalid);
});

test('F7 transfer uses its own explicit qualified header and exact two-proof body', async t => {
  const respond = (input, response, reply) => {
    if (input.op !== 'beginFriendDecisionTransferV7') return false;
    reply(response, 200, { ok: true });
    return true;
  };
  const capabilities = { scopes: 2, relayStorageHeader: 'persistent', preacceptEventsHeader: '1',
    preacceptControlHeader: '1', decisionHeadHeader: '1', decisionHostHeader: '1',
    decisionV7TransferHeader: '1' };
  const relay = await fixture(t, respond, undefined, capabilities);
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsDecisionV7Transfer, true);
  const scope = { localProfileId: relay.expected.profileId, peerProfileId: friendReference.senderId,
    requestId: friendReference.requestId, requestDigest: hexId('a') };
  const decisionGenesis = { version: 2, originProtocol: 7, scope,
    holderDeviceId: hexId('b'), holderDeviceKey: Buffer.alloc(32, 1).toString('base64url'),
    rosterHead: hexId('c'), issuedAtMs: 1800000000000, expiresAtMs: 1800000010000,
    signature: Buffer.alloc(64, 2).toString('base64url') };
  const decisionTransfer = { version: 2, originProtocol: 7, predecessorProtocol: 7, scope,
    fromEpoch: 1, toEpoch: 2, fromDeviceId: relay.expected.deviceId,
    toDeviceId: hexId('d'), toDeviceKey: Buffer.alloc(32, 3).toString('base64url'),
    rosterHead: relay.expected.rosterHead, predecessor: hexId('e'),
    issuedAtMs: 1800000000100, expiresAtMs: 1800000010000,
    signature: Buffer.alloc(64, 4).toString('base64url') };
  const input = { requesterId: friendReference.senderId, requestId: friendReference.requestId,
    decisionGenesis, decisionTransfer };
  assert.equal(await mailbox.beginFriendDecisionTransferV7(input), true);
  assert.deepEqual(relay.seen.at(-1), { op: 'beginFriendDecisionTransferV7', ...input });
  for (const bad of [
    { ...input, decisionGenesis: { ...decisionGenesis, holderDeviceId: hexId('f'), extra: true } },
    { ...input, decisionTransfer: { ...decisionTransfer, predecessorProtocol: 6 } },
    { ...input, decisionTransfer: { ...decisionTransfer, rosterHead: hexId('f') } },
    { ...input, decisionTransfer: { ...decisionTransfer, fromDeviceId: hexId('f') } },
  ]) await assert.rejects(mailbox.beginFriendDecisionTransferV7(bad), invalid);
  for (const missing of [
    { ...capabilities, decisionV7TransferHeader: undefined },
    { ...capabilities, decisionHostHeader: undefined },
    { ...capabilities, decisionV7TransferHeader: '0' },
  ]) {
    const old = await fixture(t, respond, undefined, missing);
    const open = await old.open();
    assert.equal(open.supportsDecisionV7Transfer, false);
    await assert.rejects(open.beginFriendDecisionTransferV7(input), denied);
  }
});

test('F7 exact holder lease remains untrusted and requires an independently negotiated route', async t => {
  const capabilities = { scopes: 1, relayStorageHeader: 'persistent',
    decisionV7HolderLeaseHeader: '1' };
  const bearer = Buffer.alloc(32, 7).toString('base64url');
  const scope = { localProfileId: hexId('a'), peerProfileId: hexId('3'),
    requestId: hexId('b'), requestDigest: hexId('c') };
  const decisionGenesis = { version: 2, originProtocol: 7, scope,
    holderDeviceId: hexId('d'), holderDeviceKey: Buffer.alloc(32, 2).toString('base64url'),
    rosterHead: hexId('e'), issuedAtMs: 1_800_000_000_000, expiresAtMs: 1_800_000_100_000,
    signature: Buffer.alloc(64, 3).toString('base64url') };
  const input = { requesterId: hexId('3'), requestId: scope.requestId, digest: scope.requestDigest,
    decisionGenesis, holderCapabilities: [{ recipientDeviceId: decisionGenesis.holderDeviceId,
      opaqueBearer: bearer, clientNonce: hexId('f') }], expiresAtMs: 1_800_000_090_000 };
  const lease = { schema: 1, scope: { relayId: hexId('1'), generationId: hexId('2') },
    head: { revision: 4, operation: hexId('5'), digest: hexId('6') }, lineage: {},
    decision: { requesterId: input.requesterId, requestId: input.requestId,
      friendRequestDigest: input.digest, recipientId: scope.localProfileId },
    holder: { deviceId: input.holderCapabilities[0].recipientDeviceId }, budget: { audienceCount: 1 },
    capabilityDigest: createHash('sha256').update(Buffer.from(bearer, 'base64url')).digest('hex'),
    clientNonce: input.holderCapabilities[0].clientNonce, issuedAtMs: 1_800_000_000_000,
    expiresAtMs: 1_800_000_020_000, issuerKeyId: hexId('9'),
    signature: Buffer.alloc(64, 4).toString('base64url') };
  let responseLease = lease;
  let responseHead = { revision: 5, operation: hexId('7'), digest: hexId('8') };
  const relay = await fixture(t, (sent, response, reply) => {
    if (sent.op !== 'issueFriendDecisionV7HolderCapabilities') return false;
    reply(response, 200, { leases: [responseLease], committedHead: responseHead });
    return true;
  }, undefined, capabilities);
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsDecisionV7HolderLease, true);
  assert.deepEqual(await mailbox.issueFriendDecisionV7HolderCapabilities(input),
    { status: 'unverified', leases: [lease], committedHead: responseHead });
  assert.deepEqual(relay.seen.at(-1), { op: 'issueFriendDecisionV7HolderCapabilities', ...input });
  for (const bad of [
    { ...input, holderCapabilities: [{ ...input.holderCapabilities[0], clientNonce: 'bad' }] },
    { ...input, decisionGenesis: { ...decisionGenesis, scope: { ...scope, requestDigest: hexId('f') } } },
    { ...input, expiresAtMs: decisionGenesis.expiresAtMs + 1 },
    { ...input, kind: 'withdraw' },
  ]) await assert.rejects(mailbox.issueFriendDecisionV7HolderCapabilities(bad), invalid);
  responseLease = { ...lease, holder: { deviceId: hexId('f') } };
  await assert.rejects(mailbox.issueFriendDecisionV7HolderCapabilities(input), protocol);
  const stale = await fixture(t, (sent, response, reply) => {
    if (sent.op !== 'issueFriendDecisionV7HolderCapabilities') return false;
    reply(response, 200, { leases: [lease], committedHead: { ...responseHead, revision: 4 } });
    return true;
  }, undefined, capabilities);
  await assert.rejects((await stale.open()).issueFriendDecisionV7HolderCapabilities(input), protocol);
  for (const unavailable of [
    { ...capabilities, decisionV7HolderLeaseHeader: undefined },
    { ...capabilities, relayStorageHeader: 'volatile' },
    { ...capabilities, decisionV7HolderLeaseHeader: '0' },
    { ...capabilities, scopes: 2 },
  ]) {
    const other = await fixture(t, undefined, undefined, unavailable);
    const open = await other.open();
    await assert.rejects(open.issueFriendDecisionV7HolderCapabilities(input), denied);
  }
});

test('pinned Relay Host pause during begin is temporary unavailability', async t => {
  for (const beginUnavailable of [true, 'text']) {
    const relay = await fixture(t, undefined, undefined, { beginUnavailable });
    await assert.rejects(relay.open(), { code: 'DM_RELAY_MAILBOX_UNAVAILABLE' });
    assert.deepEqual(relay.seen.map(entry => entry.op), ['begin']);
    assert.equal(relay.counts().signingCalls, 0);
  }
});

test('F7 ACK and confirmation require exact bound proofs and never use F6 operations', async t => {
  const respond = (input, response, reply) => {
    if (!['ackFriendDecisionTransferV7', 'confirmFriendDecisionTransferV7'].includes(input.op)) return false;
    reply(response, 200, { ok: true });
    return true;
  };
  const capabilities = { relayStorageHeader: 'persistent', preacceptEventsHeader: '1',
    preacceptControlHeader: '1', decisionHeadHeader: '1', decisionHostHeader: '1',
    decisionV7TransferHeader: '1' };
  function proofs(scope, toDeviceId) {
    const decisionGenesis = { version: 2, originProtocol: 7, scope,
      holderDeviceId: hexId('b'), holderDeviceKey: Buffer.alloc(32, 1).toString('base64url'),
      rosterHead: hexId('c'), issuedAtMs: 1800000000000, expiresAtMs: 1800000010000,
      signature: Buffer.alloc(64, 2).toString('base64url') };
    const decisionTransfer = { version: 2, originProtocol: 7, predecessorProtocol: 7, scope,
      fromEpoch: 1, toEpoch: 2, fromDeviceId: hexId('b'), toDeviceId,
      toDeviceKey: Buffer.alloc(32, 3).toString('base64url'), rosterHead: hexId('d'),
      predecessor: hexId('e'), issuedAtMs: 1800000000100, expiresAtMs: 1800000010000,
      signature: Buffer.alloc(64, 4).toString('base64url') };
    const intentDigest = createHash('sha256').update(JSON.stringify(decisionTransfer)).digest('hex');
    const decisionAck = { version: 2, originProtocol: 7, predecessorProtocol: 7,
      kind: 'handoff-ack', requestId: scope.requestId, requestDigest: scope.requestDigest,
      intentDigest, fromEpoch: 1, toEpoch: 2, fromDeviceId: decisionTransfer.fromDeviceId,
      toDeviceId, predecessor: decisionTransfer.predecessor, issuedAtMs: 1800000000101,
      signature: Buffer.alloc(64, 5).toString('base64url') };
    const decisionConfirmation = { version: 2, originProtocol: 7, predecessorProtocol: 7, scope,
      transferDigest: intentDigest, requesterAckDigest: createHash('sha256')
        .update(JSON.stringify(decisionAck)).digest('hex'), deviceId: toDeviceId,
      issuedAtMs: 1800000000102, signature: Buffer.alloc(64, 6).toString('base64url') };
    return { decisionGenesis, decisionTransfer, decisionAck, decisionConfirmation };
  }
  const requester = await fixture(t, respond, undefined, { ...capabilities, scopes: 1 });
  const requesterMailbox = await requester.open();
  const requestId = friendReference.requestId;
  const requesterScope = { localProfileId: hexId('a'), peerProfileId: requester.expected.profileId,
    requestId, requestDigest: hexId('f') };
  const requesterProofs = proofs(requesterScope, hexId('7'));
  const ackInput = { requesterId: requester.expected.profileId, requestId,
    decisionGenesis: requesterProofs.decisionGenesis,
    decisionTransfer: requesterProofs.decisionTransfer, decisionAck: requesterProofs.decisionAck };
  assert.equal(await requesterMailbox.ackFriendDecisionTransferV7(ackInput), true);
  assert.deepEqual(requester.seen.at(-1), { op: 'ackFriendDecisionTransferV7', ...ackInput });
  await assert.rejects(requesterMailbox.ackFriendDecisionTransferV7({ ...ackInput,
    decisionAck: { ...ackInput.decisionAck, intentDigest: hexId('0') } }), invalid);
  await assert.rejects(requesterMailbox.ackFriendDecisionTransferV7({ ...ackInput,
    decisionGenesis: { ...ackInput.decisionGenesis, originProtocol: 6 } }), invalid);
  const receiver = await fixture(t, respond, undefined, { ...capabilities, scopes: 2 });
  const receiverMailbox = await receiver.open();
  const receiverScope = { localProfileId: receiver.expected.profileId, peerProfileId: hexId('a'),
    requestId, requestDigest: hexId('f') };
  const receiverProofs = proofs(receiverScope, receiver.expected.deviceId);
  const confirmInput = { requesterId: receiverScope.peerProfileId, requestId, ...receiverProofs };
  assert.equal(await receiverMailbox.confirmFriendDecisionTransferV7(confirmInput), true);
  assert.deepEqual(receiver.seen.at(-1), { op: 'confirmFriendDecisionTransferV7', ...confirmInput });
  await assert.rejects(receiverMailbox.confirmFriendDecisionTransferV7({ ...confirmInput,
    decisionConfirmation: { ...confirmInput.decisionConfirmation,
      requesterAckDigest: hexId('0') } }), invalid);
  await assert.rejects(receiverMailbox.confirmFriendDecisionTransferV7({ ...confirmInput,
    decisionTransfer: { ...confirmInput.decisionTransfer, toDeviceId: hexId('0') } }), invalid);
  const old = await fixture(t, respond, undefined, { ...capabilities, scopes: 1,
    decisionV7TransferHeader: undefined });
  await assert.rejects((await old.open()).ackFriendDecisionTransferV7(ackInput), denied);
});

test('addressed friend request rejects invalid device proofs and scope before traffic', async t => {
  const sender = await fixture(t, undefined, undefined, { scopes: 1 });
  const outbound = await sender.open();
  const { profileId, deviceId, rosterHead } = sender.expected;
  const senderProof = signalProof(profileId, deviceId, rosterHead);
  const submission = { ...friendRequest, recipientDeviceId: destination.recipientDeviceId, senderProof };
  for (const input of [
    { ...submission, recipientDeviceId: hexId('A') },
    { ...submission, senderProof: { ...senderProof, rosterHead: hexId('0') } },
    { ...submission, senderProof: { ...senderProof, deviceId: hexId('0') } },
    { ...submission, senderProof: { ...senderProof, profileId: hexId('0') } },
    { ...submission, senderProof: { ...senderProof, root: token } },
  ]) await assert.rejects(outbound.submitDeviceFriendRequest(input), invalid);
  await assert.rejects(outbound.submitDeviceFriendRequest(submission, {
    beforeSend() {}, withSend() {},
  }), invalid);
  await assert.rejects(outbound.fetchFriendRequestSender(friendReference), denied);
  assert.deepEqual(sender.seen.map(({ op }) => op), ['begin', 'finish']);
  const receiver = await fixture(t, undefined, undefined, { scopes: 2 });
  const inbound = await receiver.open();
  await assert.rejects(inbound.submitDeviceFriendRequest(submission), denied);
  await assert.rejects(inbound.fetchFriendRequestSender({ ...friendReference, senderId: receiver.expected.profileId }), invalid);
  await assert.rejects(inbound.fetchFriendRequestSender(friendReference, {
    beforeSend() { throw new Error('synthetic revoked roster'); },
  }), /revoked roster/);
  assert.deepEqual(receiver.seen.map(({ op }) => op), ['begin', 'finish']);
});

test('first-contact sender metadata can include a separate frozen signed roster snapshot', async t => {
  const facts = renewedFriendSenderFacts();
  const relay = await fixture(t, (input, response, reply) => {
    assert.deepEqual(input, { op: 'getFriendIdentity', ...friendReference });
    reply(response, 200, facts);
    return true;
  }, undefined, { scopes: 2 });
  const mailbox = await relay.open();
  const sender = await mailbox.fetchFriendRequestSender(friendReference);
  assert.deepEqual(sender, facts);
  assert.equal(Object.isFrozen(sender.previousRoster), true);
  assert.equal(Object.isFrozen(sender.previousRoster.approval), true);
  assert.equal(Object.isFrozen(sender.previousRoster.record), true);
  assert.equal(Object.isFrozen(sender.previousRoster.record.devices[0]), true);
});

test('decision-head sender commitment remains a separate bounded public fact', async t => {
  const commitment = { version: 1, relayId: hexId('a'), generationId: hexId('b'),
    requestId: friendReference.requestId, requestDigest: hexId('c'),
    requesterId: friendReference.senderId, requesterRoot: Buffer.alloc(32, 1).toString('base64url'),
    recipientId: hexId('d'), recipientDeviceId: hexId('e'), expiresAtMs: 1000,
    signature: Buffer.alloc(64, 2).toString('base64url') };
  const relay = await fixture(t, (input, response, reply) => {
    assert.deepEqual(input, { op: 'getFriendIdentity', ...friendReference });
    reply(response, 200, { ...friendSenderFacts(), requestCommitment: commitment });
    return true;
  }, undefined, { scopes: 2 });
  const sender = await (await relay.open()).fetchFriendRequestSender(friendReference);
  assert.deepEqual(sender.requestCommitment, commitment);
  assert.equal(Object.isFrozen(sender.requestCommitment), true);
});

test('oversized first-contact sender metadata closes the mailbox even with a valid response shape', async t => {
  const body = Buffer.from(JSON.stringify(renewedFriendSenderFacts()) + ' '.repeat(18_000));
  const relay = await fixture(t, (input, response) => {
    assert.deepEqual(input, { op: 'getFriendIdentity', ...friendReference });
    response.writeHead(200, { 'Content-Type': 'application/json' });
    response.end(body);
    return true;
  }, undefined, { scopes: 2 });
  const mailbox = await relay.open();
  await assert.rejects(mailbox.fetchFriendRequestSender(friendReference), protocol);
  await assert.rejects(mailbox.fetchFriendRequestSender(friendReference), closed);
});

test('malformed first-contact sender facts close the mailbox without revealing peer-supplied details', async t => {
  const facts = friendSenderFacts();
  const renewed = renewedFriendSenderFacts();
  for (const [name, response] of [
    ['wrong sender', { ...facts, proof: { ...facts.proof, profileId: hexId('7') } }],
    ['sender device absent', { ...facts, proof: { ...facts.proof, deviceId: hexId('7') } }],
    ['legacy roster', { ...facts, roster: { ...facts.roster, version: 1 } }],
    ['extra roster field', { ...facts, roster: { ...facts.roster, credential: token } }],
    ['extra nested field', { ...facts, roster: { ...facts.roster, approval: { ...facts.roster.approval, credential: token } } }],
    ['unsafe deadline', { ...facts, roster: { ...facts.roster, record: { ...facts.roster.record, expiresAtMs: 2 ** 53 } } }],
    ['previous roster without verification time', { ...facts, previousRoster: renewed.previousRoster }],
    ['verification time without previous roster', { ...facts, verifiedAtMs: renewed.verifiedAtMs }],
    ['invalid previous roster', { ...renewed, previousRoster: { ...renewed.previousRoster, version: 1 } }],
    ['unrelated previous root', { ...renewed, previousRoster: { ...renewed.previousRoster, root: Buffer.alloc(32, 6).toString('base64url') } }],
    ['non-advancing current revision', { ...renewed, roster: renewed.previousRoster }],
    ['unsafe verification time', { ...renewed, verifiedAtMs: 2 ** 53 }],
    ['verification after signed window', { ...renewed, verifiedAtMs: renewed.previousRoster.record.expiresAtMs }],
  ]) {
    await t.test(name, async child => {
      const relay = await fixture(child, (input, replyTo, reply) => {
        assert.deepEqual(input, { op: 'getFriendIdentity', ...friendReference });
        reply(replyTo, 200, response);
        return true;
      }, undefined, { scopes: 2 });
      const mailbox = await relay.open();
      await assert.rejects(mailbox.fetchFriendRequestSender(friendReference), error => {
        assert.equal(error.code, protocol.code);
        assert.equal(error.message.includes(token), false);
        return true;
      });
      await assert.rejects(mailbox.fetchFriendRequestSender(friendReference), closed);
      assert.equal(relay.seen.length, 3);
    });
  }
});

const friendRosterRange = { ...friendReference, knownRevision: 5, knownHead: hexId('6'), rosterHead: hexId('7') };

function friendRosterChain(count, firstRevision = friendRosterRange.knownRevision) {
  const { roster } = friendSenderFacts();
  return Array.from({ length: count }, (_, index) => ({
    ...roster,
    record: {
      ...roster.record, revision: firstRevision + index, predecessor: hexId('8'),
      ...(index === 1 && { devices: [{ deviceId: hexId('9'), deviceKey: roster.approval.writerKey }] }),
    },
    ...(index === 1 && { approval: { ...roster.approval, writerDevice: hexId('9') } }),
  }));
}

const friendTargetLookup = {
  recipientId: friendRequest.recipientId, friendCode: friendRequest.friendCode, requestId: friendRequest.requestId,
  knownRevision: 0, knownHead: '', recipientDeviceId: '',
};
const friendTargetGuard = { withSend: start => start() };

function friendTargetFacts(knownRevision = 0) {
  const { roster, proof } = friendSenderFacts();
  const history = knownRevision ? friendRosterChain(3, knownRevision) : [];
  return { peerDeviceId: proof.deviceId, issuedNotBeforeMs: friendRequest.expiresAtMs - 1000, expiresAtMs: friendRequest.expiresAtMs,
    roster: history.length ? history.at(-1) : roster, chain: history.slice(0, -1) };
}

test('first-contact target lookup snapshots the exact code and retry device and parses a bounded chain', async t => {
  const fresh = friendTargetFacts();
  const later = friendTargetFacts(5);
  const known = { ...friendTargetLookup, knownRevision: 5, knownHead: hexId('7'), recipientDeviceId: fresh.peerDeviceId };
  const unchanged = { ...known, knownRevision: later.roster.record.revision };
  const relay = await fixture(t, (input, response, reply) => {
    assert.equal(input.op, 'getFriendTarget');
    if (input.knownRevision === 0) reply(response, 200, fresh);
    else if (input.knownRevision === 5) reply(response, 200, later);
    else reply(response, 200, { ...later, chain: [] });
    return true;
  }, undefined, { scopes: 1, friendTargetHeader: '1' });
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsFriendTarget, true);
  const draft = { ...friendTargetLookup };
  assert.deepEqual(await mailbox.lookupFriendTarget(draft, { withSend(start) {
    draft.friendCode = Buffer.alloc(32).toString('base64url');
    draft.recipientDeviceId = hexId('d');
    start();
  } }), fresh);
  const result = await mailbox.lookupFriendTarget(known, friendTargetGuard);
  assert.deepEqual(result, later);
  assert.equal(Object.isFrozen(result), true);
  assert.equal(Object.isFrozen(result.roster.record.devices), true);
  assert.equal(Object.isFrozen(result.chain), true);
  assert.equal(Object.isFrozen(result.chain[0].record), true);
  assert.deepEqual(await mailbox.lookupFriendTarget(unchanged, friendTargetGuard), { ...later, chain: [] });
  assert.deepEqual(relay.seen.slice(2), [friendTargetLookup, known, unchanged].map(body => ({ op: 'getFriendTarget', ...body })));
});

test('older or incorrectly scoped Relay sessions never receive a first-contact lookup bearer', async t => {
  for (const [scope, header] of [[1, undefined], [1, '0'], [1, '1, 1'], [1, ['1', '1']], [2, '1']]) {
    const relay = await fixture(t, () => assert.fail('lookup must not send the bearer'), undefined, { scopes: scope, friendTargetHeader: header });
    const mailbox = await relay.open();
    assert.equal(mailbox.supportsFriendTarget, header === '1');
    await assert.rejects(mailbox.lookupFriendTarget(friendTargetLookup, friendTargetGuard), denied);
    assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
  }
});

test('first-contact lookup rejects invalid inputs and cannot start after the trusted handoff retires', async t => {
  const relay = await fixture(t, () => assert.fail('invalid lookup must not send the bearer'), undefined, { scopes: 1, friendTargetHeader: '1' });
  const mailbox = await relay.open();
  for (const input of [
    { ...friendTargetLookup, recipientId: relay.expected.profileId },
    { ...friendTargetLookup, requestId: hexId('A') },
    { ...friendTargetLookup, friendCode: friendTargetLookup.friendCode + '=' },
    { ...friendTargetLookup, knownRevision: -1 },
    { ...friendTargetLookup, knownRevision: 1 },
    { ...friendTargetLookup, knownHead: hexId('d') },
    { ...friendTargetLookup, knownRevision: Number.MAX_SAFE_INTEGER + 1 },
    { ...friendTargetLookup, recipientDeviceId: null },
    { ...friendTargetLookup, extra: true },
  ]) await assert.rejects(mailbox.lookupFriendTarget(input, friendTargetGuard), invalid);
  await assert.rejects(mailbox.lookupFriendTarget(friendTargetLookup), invalid);
  await assert.rejects(mailbox.lookupFriendTarget(friendTargetLookup, { beforeSend() {} }), invalid);
  let late;
  await assert.rejects(mailbox.lookupFriendTarget(friendTargetLookup, { withSend(start) { late = start; } }), invalid);
  assert.throws(() => late(), invalid);
  const retired = new AbortController();
  await assert.rejects(mailbox.lookupFriendTarget(friendTargetLookup, {
    signal: retired.signal, withSend(start) { retired.abort(); start(); },
  }), closed);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
});

test('first-contact target responses deny misbound, stale, oversized or ambiguous roster windows', async t => {
  const facts = friendTargetFacts(5);
  const lookup = { ...friendTargetLookup, knownRevision: 5, knownHead: hexId('d'), recipientDeviceId: facts.peerDeviceId };
  for (const [input, response] of [
    [{ ...lookup, recipientDeviceId: hexId('d') }, facts],
    [lookup, { ...facts, peerDeviceId: hexId('d') }],
    [lookup, { ...facts, expiresAtMs: facts.issuedNotBeforeMs }],
    [lookup, { ...facts, issuedNotBeforeMs: 0 }],
    [lookup, { ...facts, chain: [] }],
    [lookup, { ...facts, chain: [...facts.chain].reverse() }],
    [lookup, { ...facts, chain: friendRosterChain(17) }],
    [lookup, { ...facts, roster: friendTargetFacts().roster, chain: [] }],
    [lookup, { ...facts, roster: { ...facts.roster, root: Buffer.alloc(32, 34).toString('base64url') } }],
    [lookup, { ...facts, friendCode: friendTargetLookup.friendCode }],
    [friendTargetLookup, facts],
  ]) {
    const relay = await fixture(t, (_input, res, reply) => { reply(res, 200, response); return true; }, undefined,
      { scopes: 1, friendTargetHeader: '1' });
    const mailbox = await relay.open();
    await assert.rejects(mailbox.lookupFriendTarget(input, friendTargetGuard), { ...protocol, message: 'Relay mailbox protocol' });
    await assert.rejects(mailbox.lookupFriendTarget(input, friendTargetGuard), closed);
    assert.equal(relay.seen.length, 3);
  }
});

test('first-contact roster chain is fetched on the authenticated connection and frozen', async t => {
  const chain = friendRosterChain(16);
  const relay = await fixture(t, (input, response, reply) => {
    assert.deepEqual(input, { op: 'getFriendRosterChain', ...friendRosterRange });
    reply(response, 200, { chain });
    return true;
  }, undefined, { scopes: 2 });
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsFriendRosterChain, true);
  const request = { ...friendRosterRange };
  const result = await mailbox.fetchFriendRequestRosterChain(request, {
    withSend(start) {
      request.knownHead = hexId('0');
      start();
    },
  });
  assert.deepEqual(result, chain);
  assert.equal(Object.isFrozen(result), true);
  assert.equal(Object.isFrozen(result[1]), true);
  assert.equal(Object.isFrozen(result[1].approval), true);
  assert.equal(Object.isFrozen(result[1].record), true);
  assert.equal(Object.isFrozen(result[1].record.devices), true);
  assert.equal(Object.isFrozen(result[1].record.devices[0]), true);
  assert.deepEqual(relay.counts(), { connects: 1, tlsOpened: 1, signingCalls: 1, maxActive: 1 });
});

test('older Relays omit chain support and keep the existing session usable', async t => {
  const relay = await fixture(t, (input, response, reply) => {
    assert.deepEqual(input, { op: 'pendingFriend', cursor: null });
    reply(response, 200, { items: [], nextCursor: null });
    return true;
  }, undefined, { scopes: 2 }, false);
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsFriendRosterChain, false);
  await assert.rejects(mailbox.fetchFriendRequestRosterChain(friendRosterRange), denied);
  assert.deepEqual(await mailbox.pendingFriendRequests(null), { items: [], nextCursor: null });
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish', 'pendingFriend']);
});

test('response protocol uses the scoped roles on the existing authenticated socket', async t => {
  const submit = { requesterId: hexId('d'), requestId: hexId('b'), expiresAtMs: destination.expiresAtMs, ciphertext: bytes };
  const reference = { requestId: submit.requestId };
  const acknowledgement = { ...reference, digest };
  const responder = await fixture(t, (input, response, reply) => {
    assert.deepEqual(input, { op: 'submitFriendResolution', ...submit, ciphertext: bytes.toString('base64') });
    reply(response, 200, { sequence: '17', expiresAtMs: submit.expiresAtMs - 1 });
    return true;
  }, undefined, { scopes: 2 }, true, true);
  const sender = await responder.open();
  assert.equal(sender.supportsFriendResolution, true);
  const scoped = { profileId: responder.expected.profileId, deviceId: responder.expected.deviceId };
  assert.equal(readAuthenticatedFriendResolutionRoute(sender, scoped, 'send').origin, responder.origin);
  assert.throws(() => readAuthenticatedFriendResolutionRoute(sender, scoped, 'receive'), denied);
  assert.throws(() => readAuthenticatedFriendResolutionRoute(sender, { ...scoped, deviceId: hexId('f') }, 'send'), denied);
  await assert.rejects(sender.submitFriendResolution({ ...submit, requesterId: scoped.profileId }), invalid);
  await assert.rejects(sender.submitFriendResolution({ ...submit, extra: 'wire fields are exact' }), invalid);
  await assert.rejects(sender.fetchFriendResolution(reference), denied);
  await assert.rejects(sender.acknowledgeFriendResolution(acknowledgement), denied);
  assert.deepEqual(await sender.submitFriendResolution(submit, { withSend(start) { start(); } }),
    { sequence: '17', expiresAtMs: submit.expiresAtMs - 1 });

  const requester = await fixture(t, (input, response, reply) => {
    if (input.op === 'fetchFriendResolution') {
      assert.deepEqual(input, { op: 'fetchFriendResolution', ...reference });
      reply(response, 200, { ciphertext: bytes.toString('base64'), expiresAtMs: submit.expiresAtMs - 1 });
    } else {
      assert.deepEqual(input, { op: 'acknowledgeFriendResolution', ...acknowledgement });
      reply(response, 200, { ok: true });
    }
    return true;
  }, undefined, { scopes: 1 }, true, true);
  const receiver = await requester.open();
  assert.equal(readAuthenticatedFriendResolutionRoute(receiver, requester.expected, 'receive').origin, requester.origin);
  await assert.rejects(receiver.submitFriendResolution(submit), denied);
  await assert.rejects(receiver.fetchFriendResolution({ ...reference, peerDeviceId: hexId('c') }), invalid);
  await assert.rejects(receiver.acknowledgeFriendResolution({ ...acknowledgement, digest: 'bad' }), invalid);
  assert.deepEqual(await receiver.fetchFriendResolution(reference),
    { ciphertext: bytes, expiresAtMs: submit.expiresAtMs - 1 });
  await receiver.acknowledgeFriendResolution(acknowledgement);
  assert.equal(responder.counts().connects, 1);
  assert.equal(requester.counts().connects, 1);
});

test('a relay without response capability leaves the existing request session usable', async t => {
  const relay = await fixture(t, (input, response, reply) => {
    assert.deepEqual(input, { op: 'pendingFriend', cursor: null });
    reply(response, 200, { items: [], nextCursor: null });
    return true;
  }, undefined, { scopes: 3 });
  const mailbox = await relay.open();
  const requestId = hexId('a');
  assert.equal(mailbox.supportsFriendResolution, false);
  assert.equal(mailbox.supportsPreacceptEvents, false);
  await assert.rejects(mailbox.issueOpaqueFriendCapability({}), denied);
  await assert.rejects(mailbox.submitOpaqueFriendEvent({}), denied);
  await assert.rejects(mailbox.pendingOpaqueFriendEvents(), denied);
  await assert.rejects(mailbox.fetchOpaqueFriendEvent({}), denied);
  await assert.rejects(mailbox.ackOpaqueFriendEvent({}), denied);
  await assert.rejects(mailbox.submitOpaqueFriendReceipt({}), denied);
  await assert.rejects(mailbox.pendingOpaqueFriendReceipts(), denied);
  await assert.rejects(mailbox.fetchOpaqueFriendReceipt({}), denied);
  await assert.rejects(mailbox.ackOpaqueFriendReceipt({}), denied);
  await assert.rejects(mailbox.submitFriendResolution({ requesterId: hexId('c'), requestId, expiresAtMs: destination.expiresAtMs,
    ciphertext: bytes }), denied);
  await assert.rejects(mailbox.fetchFriendResolution({ requestId }), denied);
  await assert.rejects(mailbox.acknowledgeFriendResolution({ requestId, digest }), denied);
  assert.deepEqual(await mailbox.pendingFriendRequests(), { items: [], nextCursor: null });
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish', 'pendingFriend']);
});

test('preaccept event transport requires an explicit feature and keeps the semantic kind inside ciphertext', async t => {
  const recipientId = hexId('a'), recipientDeviceId = hexId('b');
  const requestId = hexId('c'), envelopeId = hexId('d'), senderId = hexId('e');
  const opaqueBearer = Buffer.alloc(32, 7).toString('base64url');
  const ciphertext = Buffer.alloc(2112, 9);
  const expiresAtMs = 1_800_000_060_000;
  const relay = await fixture(t, (input, response, reply) => {
    assert.equal(Object.hasOwn(input, 'kind'), false);
    if (input.op === 'issueOpaqueFriendCapability') {
      assert.deepEqual(input, { op: input.op, recipientId, recipientDeviceId, requestId, opaqueBearer, expiresAtMs });
      reply(response, 200, { expiresAtMs });
      return true;
    }
    if (input.op === 'submitOpaqueFriendEvent') {
      assert.deepEqual(input, { op: input.op, recipientId, recipientDeviceId, requestId,
        envelopeId, opaqueBearer, expiresAtMs, ciphertext: ciphertext.toString('base64') });
      reply(response, 200, { sequence: '1' });
      return true;
    }
    if (input.op === 'pendingOpaqueFriendEvent') {
      assert.deepEqual(input, { op: input.op, cursor: null });
      reply(response, 200, { items: [{ senderId, senderDeviceId: hexId('f'), requestId, eventId: envelopeId, expiresAtMs }],
        nextCursor: null });
      return true;
    }
    if (input.op === 'fetchOpaqueFriendEvent') {
      assert.deepEqual(input, { op: input.op, senderId, envelopeId });
      reply(response, 200, { ciphertext: ciphertext.toString('base64'), expiresAtMs });
      return true;
    }
    if (input.op === 'ackOpaqueFriendEvent') {
      assert.deepEqual(input, { op: input.op, senderId, envelopeId, digest: hexId('1') });
      reply(response, 200, { ok: true });
      return true;
    }
    return false;
  }, undefined, { scopes: 3, relayStorageHeader: 'persistent', preacceptEventsHeader: '1' });
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsPreacceptEvents, true);
  assert.deepEqual(await mailbox.issueOpaqueFriendCapability({ recipientId, recipientDeviceId,
    requestId, opaqueBearer, expiresAtMs }), { expiresAtMs });
  assert.equal(await mailbox.submitOpaqueFriendEvent({ recipientId, recipientDeviceId,
    requestId, envelopeId, opaqueBearer, expiresAtMs, ciphertext }), '1');
  assert.deepEqual((await mailbox.pendingOpaqueFriendEvents()).items[0],
    { senderId, senderDeviceId: hexId('f'), requestId, eventId: envelopeId, expiresAtMs });
  assert.deepEqual(await mailbox.fetchOpaqueFriendEvent({ senderId, envelopeId }), { ciphertext, expiresAtMs });
  await mailbox.ackOpaqueFriendEvent({ senderId, envelopeId, digest: hexId('1') });
  assert.equal(relay.seen.length, 7);
});

test('reverse preaccept control issuer requires its independent qualified header', async t => {
  const recipientId = hexId('a'), recipientDeviceId = hexId('b'), requestId = hexId('c');
  const opaqueBearer = Buffer.alloc(32, 8).toString('base64url');
  const expiresAtMs = 1_800_000_060_000;
  const input = { recipientId, recipientDeviceId, requestId, opaqueBearer, expiresAtMs };
  for (const header of [undefined, '0', '1']) {
    const relay = await fixture(t, (request, response, reply) => {
      assert.deepEqual(request, { op: 'issueOpaqueFriendControlCapability', ...input });
      reply(response, 200, { expiresAtMs });
      return true;
    }, undefined, { scopes: 3, relayStorageHeader: 'persistent', preacceptEventsHeader: '1',
      preacceptControlHeader: header });
    const mailbox = await relay.open();
    assert.equal(mailbox.supportsPreacceptControl, header === '1');
    if (header === '1') {
      assert.deepEqual(await mailbox.issueOpaqueFriendControlCapability(input), { expiresAtMs });
      assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish', 'issueOpaqueFriendControlCapability']);
    } else {
      await assert.rejects(mailbox.issueOpaqueFriendControlCapability(input), { code: 'DM_RELAY_MAILBOX_DENIED' });
      assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
    }
  }
});

test('preaccept reverse receipts use the same gated opaque transport without a semantic outcome', async t => {
  const recipientId = hexId('a'), recipientDeviceId = hexId('b');
  const eventId = hexId('c'), receiptId = hexId('d'), senderId = hexId('e');
  const ciphertext = Buffer.alloc(2080, 9);
  const expiresAtMs = 1_800_000_060_000;
  const relay = await fixture(t, (input, response, reply) => {
    assert.equal(Object.hasOwn(input, 'kind'), false);
    assert.equal(Object.hasOwn(input, 'outcome'), false);
    if (input.op === 'submitOpaqueFriendReceipt') {
      assert.deepEqual(input, { op: input.op, recipientId, recipientDeviceId,
        requestId: eventId, envelopeId: receiptId, expiresAtMs, ciphertext: ciphertext.toString('base64') });
      reply(response, 200, { sequence: '1' });
      return true;
    }
    if (input.op === 'pendingOpaqueFriendReceipt') {
      assert.deepEqual(input, { op: input.op, cursor: null });
      reply(response, 200, { items: [{ senderId, senderDeviceId: hexId('f'), requestId: eventId,
        envelopeId: receiptId, expiresAtMs }], nextCursor: null });
      return true;
    }
    if (input.op === 'fetchOpaqueFriendReceipt') {
      assert.deepEqual(input, { op: input.op, senderId, requestId: eventId, envelopeId: receiptId });
      reply(response, 200, { ciphertext: ciphertext.toString('base64'), expiresAtMs });
      return true;
    }
    if (input.op === 'ackOpaqueFriendReceipt') {
      assert.deepEqual(input, { op: input.op, senderId, requestId: eventId,
        envelopeId: receiptId, digest: hexId('1') });
      reply(response, 200, { ok: true });
      return true;
    }
    return false;
  }, undefined, { scopes: 3, relayStorageHeader: 'persistent', preacceptEventsHeader: '1' });
  const mailbox = await relay.open();
  assert.equal(await mailbox.submitOpaqueFriendReceipt({ recipientId, recipientDeviceId,
    requestId: eventId, envelopeId: receiptId, expiresAtMs, ciphertext }), '1');
  assert.equal((await mailbox.pendingOpaqueFriendReceipts()).items[0].requestId, eventId);
  assert.deepEqual(await mailbox.fetchOpaqueFriendReceipt({ senderId, requestId: eventId, envelopeId: receiptId }),
    { ciphertext, expiresAtMs });
  await mailbox.ackOpaqueFriendReceipt({ senderId, requestId: eventId, envelopeId: receiptId, digest: hexId('1') });
});

test('preaccept pending page rejects a legacy event without its exact request binding', async t => {
  const relay = await fixture(t, (input, response, reply) => {
    assert.deepEqual(input, { op: 'pendingOpaqueFriendEvent', cursor: null });
    reply(response, 200, { items: [{ senderId: hexId('a'), senderDeviceId: hexId('b'),
      eventId: hexId('c'), expiresAtMs: 1_800_000_060_000 }], nextCursor: null });
    return true;
  }, undefined, { scopes: 3, relayStorageHeader: 'persistent', preacceptEventsHeader: '1' });
  const mailbox = await relay.open();
  await assert.rejects(mailbox.pendingOpaqueFriendEvents(), { code: 'DM_RELAY_MAILBOX_PROTOCOL' });
});

test('direct consent sends only the issued digest and exact revocation ID after the local handoff', async t => {
  const requestId = hexId('a');
  const offer = { digest: hexId('b') };
  const revoke = { ...offer, requestId };
  let calls = 0;
  const relay = await fixture(t, (input, response, reply) => {
    calls++;
    if (calls === 3) {
      assert.deepEqual(input, { op: 'invalidateDirectConsent', ...revoke });
      reply(response, 200, { ok: true });
    } else {
      assert.deepEqual(input, { op: 'confirmDirectConsent', ...offer });
      reply(response, 200, calls < 3 ? { committed: calls === 2 } : { committed: true, routeId: hexId('c') });
    }
    return true;
  }, undefined, { scopes: 12 }, true, false, undefined, undefined, undefined, undefined, '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsDirectConsent, true);
  const guard = { withSend: handoff => handoff() };
  await assert.rejects(mailbox.confirmDirectConsent(offer), invalid);
  await assert.rejects(mailbox.confirmDirectConsent({ ...offer, profileId: hexId('d') }, guard), invalid);
  await assert.rejects(mailbox.invalidateDirectConsent({ ...revoke, requestId: 'bad' }, guard), invalid);
  await assert.rejects(mailbox.confirmDirectConsent(offer, { withSend() { throw Object.assign(new Error('local fence'), denied); } }), denied);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
  assert.deepEqual(await mailbox.confirmDirectConsent(offer, guard), { committed: false });
  assert.deepEqual(await mailbox.confirmDirectConsent(offer, guard), { committed: true });
  await mailbox.invalidateDirectConsent(revoke, guard);
  await assert.rejects(mailbox.confirmDirectConsent(offer, guard), { code: 'DM_RELAY_MAILBOX_PROTOCOL' });
  await assert.rejects(mailbox.confirmDirectConsent(offer, guard), { code: 'DM_RELAY_MAILBOX_CLOSED' });
  assert.equal(calls, 4);
});

test('direct consent lookup requires the guarded digest and exact active or inactive response', async t => {
  const offer = { digest: hexId('b') };
  const active = { active: true, sendRevision: 8, receiveRevision: 10, expiresAtMs: 1_800_000_001_000 };
  const invalidReplies = [{ active: false, expiresAtMs: active.expiresAtMs }, { ...active, extra: true },
    { ...active, sendRevision: 0 }, { ...active, receiveRevision: '10' },
    { ...active, expiresAtMs: Number.MAX_SAFE_INTEGER + 1 }, { ...active, expiresAtMs: 1.5 }];
  for (const replyBody of [{ active: false }, active, ...invalidReplies]) {
    const relay = await fixture(t, (input, response, reply) => {
      assert.deepEqual(input, { op: 'lookupDirectConsent', ...offer });
      reply(response, 200, replyBody);
      return true;
    }, undefined, { scopes: 12 }, true, false, undefined, undefined, undefined, undefined, '1');
    const mailbox = await relay.open();
    const guard = { withSend: handoff => handoff() };
    await assert.rejects(mailbox.lookupDirectConsent(offer), invalid);
    await assert.rejects(mailbox.lookupDirectConsent({ ...offer, deviceId: hexId('a') }, guard), invalid);
    await assert.rejects(mailbox.lookupDirectConsent(offer, { withSend() { throw Object.assign(new Error('local fence'), denied); } }), denied);
    assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
    if (invalidReplies.includes(replyBody)) await assert.rejects(mailbox.lookupDirectConsent(offer, guard), protocol);
    else assert.deepEqual(await mailbox.lookupDirectConsent(offer, guard), replyBody);
    mailbox.close();
  }
});

test('authenticated v2 consent lookup binds a 12-minute message TTL without changing v1', async t => {
  const offer = { digest: hexId('b') };
  const active = { version: 2, active: true, sendRevision: 8, receiveRevision: 10,
    expiresAtMs: 1_800_000_900_000, observedAtMs: 1_800_000_000_000,
    maxMessageTTLms: 720_000, maxAttachmentTTLms: 720_000 };
  const relay = await fixture(t, (input, response, reply) => {
    assert.deepEqual(input, { op: 'lookupDirectConsentV2', ...offer });
    reply(response, 200, active);
    return true;
  }, undefined, { scopes: 12, directConsentTTLHeader: '2' }, true, false,
  undefined, undefined, undefined, undefined, '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsDirectConsentTTL, true);
  const guard = { withSend: start => start() };
  assert.deepEqual(await mailbox.lookupDirectConsentV2(offer, guard), active);
  mailbox.close();
  const old = await fixture(t, () => assert.fail('v2 request must not reach a legacy Relay'), undefined,
    { scopes: 12 }, true, false, undefined, undefined, undefined, undefined, '1');
  const oldMailbox = await old.open();
  assert.equal(oldMailbox.supportsDirectConsentTTL, false);
  await assert.rejects(oldMailbox.lookupDirectConsentV2(offer, guard), denied);
  oldMailbox.close();
});

test('authenticated lookup marks only its own HTTPS timeout, never a TLS or authorization failure', async t => {
  const offer = { digest: hexId('b') };
  const relay = await fixture(t, async (input, response) => {
    assert.deepEqual(input, { op: 'lookupDirectConsent', ...offer });
    await new Promise(resolve => response.once('close', resolve));
    return true;
  }, undefined, { scopes: 12 }, true, false, undefined, undefined, undefined, undefined, '1');
  const mailbox = await relay.open();
  let handedOff = false;
  await assert.rejects(mailbox.lookupDirectConsent(offer, { signal: AbortSignal.timeout(50), withSend(start) {
    handedOff = true;
    start();
  } }), error => error?.code === 'DM_RELAY_MAILBOX_CLOSED' && error.operationTimedOut === true);
  assert.equal(handedOff, true);
  assert.deepEqual(relay.seen.at(-1), { op: 'lookupDirectConsent', ...offer });
  mailbox.close();
  await assert.rejects(relay.open({ async openTLS() { throw Object.assign(new Error('pin mismatch'), { code: 'DM_RELAY_TLS_PIN_MISMATCH' }); } }),
    error => error?.operationTimedOut !== true);
  const deniedRelay = await fixture(t, () => assert.fail('denied lookup must not reach network'),
    undefined, { scopes: 12 }, true, false, undefined, undefined, undefined, undefined, undefined);
  const deniedMailbox = await deniedRelay.open();
  await assert.rejects(deniedMailbox.lookupDirectConsent(offer, { signal: AbortSignal.timeout(50), withSend: start => start() }),
    error => error?.code === 'DM_RELAY_MAILBOX_DENIED' && error.operationTimedOut !== true);
  deniedMailbox.close();
});

test('direct consent denies old and ambiguous Relay capabilities and sessions lacking either direct scope', async t => {
  for (const [header, scopes, advertised] of [[undefined, 12, false], [['1', '1'], 12, false], ['1', 4, true], ['1', 8, true]]) {
    const relay = await fixture(t, () => assert.fail('direct consent must not reach Relay'), undefined, { scopes },
      true, false, undefined, undefined, undefined, undefined, header);
    const mailbox = await relay.open();
    assert.equal(mailbox.supportsDirectConsent, advertised);
    const guard = { withSend: handoff => handoff() };
    await assert.rejects(mailbox.confirmDirectConsent({ digest: hexId('b') }, guard), denied);
    await assert.rejects(mailbox.lookupDirectConsent({ digest: hexId('b') }, guard), denied);
    await assert.rejects(mailbox.invalidateDirectConsent({ digest: hexId('b'), requestId: hexId('a') }, guard), denied);
    assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
    mailbox.close();
  }
});

test('direct consent issuance accepts only the guarded request and exact peer-bound offer', async t => {
  const request = { requesterId: hexId('d'), requestId: hexId('a') };
  const offer = { digest: hexId('b'), peerProfileId: hexId('e'), peerDeviceId: hexId('f'), challengeExpiresAtMs: 1_800_000_001_000 };
  const extended = { ...offer, routeExpiresAtMs: 1_800_000_002_000 };
  const requestingExpiry = { ...request, includeRouteExpiry: true };
  for (const [input, body, valid] of [[request, offer, true], [requestingExpiry, extended, true],
    [request, extended], [requestingExpiry, offer], [requestingExpiry, { ...extended, grantId: hexId('6') }],
    [requestingExpiry, { ...offer, routeExpiresAtMs: offer.challengeExpiresAtMs - 1 }],
    [requestingExpiry, { ...offer, routeExpiresAtMs: offer.challengeExpiresAtMs }],
    [requestingExpiry, { ...offer, routeExpiresAtMs: null }],
    [requestingExpiry, { ...offer, routeExpiresAtMs: Number.MAX_SAFE_INTEGER + 1 }],
    [request, { ...offer, peerDeviceId: 'wrong' }], [request, { ...offer, peerProfileId: hexId('3') }],
    [request, { ...offer, challengeExpiresAtMs: Number.MAX_SAFE_INTEGER + 1 }]]) {
    const relay = await fixture(t, (received, response, reply) => {
      assert.deepEqual(received, { op: 'issueDirectConsent', ...input });
      reply(response, 200, body);
      return true;
    }, undefined, { scopes: 12 }, true, false, undefined, undefined, undefined, undefined, '1', '1');
    const mailbox = await relay.open();
    assert.equal(mailbox.supportsDirectConsentIssue, true);
    const guard = { withSend: handoff => handoff() };
    await assert.rejects(mailbox.issueDirectConsent(request), invalid);
    await assert.rejects(mailbox.issueDirectConsent({ ...request, peerDeviceId: hexId('f') }, guard), invalid);
    await assert.rejects(mailbox.issueDirectConsent({ ...request, includeRouteExpiry: false }, guard), invalid);
    await assert.rejects(mailbox.issueDirectConsent(request, { withSend() { throw Object.assign(new Error('local fence'), denied); } }), denied);
    assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
    if (valid) assert.deepEqual(await mailbox.issueDirectConsent(input, guard), body);
    else await assert.rejects(mailbox.issueDirectConsent(input, guard), protocol);
    mailbox.close();
  }
});

test('direct consent issuance is opt-in without changing existing consent capability', async t => {
  for (const [header, issue, scopes, supported] of [['1', undefined, 12, false], ['1', ['1', '1'], 12, false],
    [undefined, '1', 12, false], ['1', '1', 4, true], ['1', '1', 8, true]]) {
    const relay = await fixture(t, (input, response, reply) => {
      assert.equal(input.op, 'confirmDirectConsent');
      reply(response, 200, { committed: false });
      return true;
    }, undefined, { scopes }, true, false, undefined, undefined, undefined, undefined, header, issue);
    const mailbox = await relay.open();
    assert.equal(mailbox.supportsDirectConsentIssue, supported);
    const guard = { withSend: handoff => handoff() };
    await assert.rejects(mailbox.issueDirectConsent({ requesterId: hexId('d'), requestId: hexId('a') }, guard), denied);
    assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
    if (header === '1' && scopes === 12) assert.deepEqual(await mailbox.confirmDirectConsent({ digest: hexId('b') }, guard), { committed: false });
    mailbox.close();
  }
});

test('direct consent refresh uses independently guarded anchor and successor requests over TLS', async t => {
  const anchorDigest = hexId('a');
  const offer = { digest: hexId('b'), peerProfileId: hexId('e'), peerDeviceId: hexId('f'),
    challengeExpiresAtMs: 1_800_000_001_000, routeExpiresAtMs: 1_800_000_002_000,
    localRosterHead: hexId('5'), peerRosterHead: hexId('6') };
  let confirmations = 0;
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op === 'issueDirectConsentRefresh') {
      assert.deepEqual(input, { op: 'issueDirectConsentRefresh', digest: anchorDigest });
      reply(response, 200, offer);
    } else {
      assert.deepEqual(input, { op: 'confirmDirectConsentRefresh', digest: offer.digest, anchorDigest });
      confirmations++;
      reply(response, 200, confirmations === 3 ? { committed: 'true' } : { committed: confirmations === 2 });
    }
    return true;
  }, undefined, { directConsentRefreshHeader: '1' }, true, false, undefined, undefined, undefined, undefined, '1', '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsDirectConsentRefresh, true);
  const issue = { digest: anchorDigest };
  const confirm = { digest: offer.digest, anchorDigest };
  const guard = { withSend: handoff => handoff() };
  const deniedGuard = { withSend() { throw Object.assign(new Error('local fence'), denied); } };
  await assert.rejects(mailbox.issueDirectConsentRefresh(issue), invalid);
  await assert.rejects(mailbox.issueDirectConsentRefresh({ ...issue, includeRouteExpiry: true }, guard), invalid);
  await assert.rejects(mailbox.issueDirectConsentRefresh(issue, deniedGuard), denied);
  await assert.rejects(mailbox.confirmDirectConsentRefresh(confirm), invalid);
  await assert.rejects(mailbox.confirmDirectConsentRefresh({ ...confirm, digest: anchorDigest }, guard), invalid);
  await assert.rejects(mailbox.confirmDirectConsentRefresh({ ...confirm, anchorDigest: 'bad' }, guard), invalid);
  await assert.rejects(mailbox.confirmDirectConsentRefresh(confirm, deniedGuard), denied);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);

  assert.deepEqual(await mailbox.issueDirectConsentRefresh(issue, guard), offer);
  assert.deepEqual(await mailbox.confirmDirectConsentRefresh(confirm, guard), { committed: false });
  assert.deepEqual(await mailbox.confirmDirectConsentRefresh(confirm, guard), { committed: true });
  await assert.rejects(mailbox.confirmDirectConsentRefresh(confirm, guard), protocol);
  await assert.rejects(mailbox.confirmDirectConsentRefresh(confirm, guard), { code: 'DM_RELAY_MAILBOX_CLOSED' });
});

test('historical consent completion requires its dedicated capability and carries no active route status', async t => {
  const request = { digest: hexId('b'), anchorDigest: hexId('a') };
  const result = { sendRevision: 2, receiveRevision: 3, routeExpiresAtMs: 1_800_000_006_000,
    localRosterHead: hexId('d'), peerRosterHead: hexId('e') };
  let corrupt = false;
  const relay = await fixture(t, (input, response, reply) => {
    assert.deepEqual(input, { op: 'getDirectConsentRefreshCompletion', ...request });
    reply(response, 200, corrupt ? { ...result, active: true } : result);
    return true;
  }, undefined, { directConsentRefreshHeader: '1', directConsentRefreshCompletionHeader: '1' },
  true, false, undefined, undefined, undefined, undefined, '1', '1');
  const mailbox = await relay.open();
  const guard = { withSend: start => start() };
  assert.equal(mailbox.supportsDirectConsentRefreshCompletion, true);
  await assert.rejects(mailbox.getDirectConsentRefreshCompletion(request), invalid);
  await assert.rejects(mailbox.getDirectConsentRefreshCompletion({ ...request, digest: request.anchorDigest }, guard), invalid);
  assert.deepEqual(await mailbox.getDirectConsentRefreshCompletion(request, guard), result);
  corrupt = true;
  await assert.rejects(mailbox.getDirectConsentRefreshCompletion(request, guard), protocol);

  const fixed = await fixture(t, () => assert.fail('unadvertised completion must stay local'), undefined,
    { directConsentRefreshHeader: '1' }, true, false, undefined, undefined, undefined, undefined, '1', '1');
  const older = await fixed.open();
  assert.equal(older.supportsDirectConsentRefreshCompletion, false);
  await assert.rejects(older.getDirectConsentRefreshCompletion(request, guard), denied);
});

test('direct consent refresh is opt-in and needs both direct scopes', async t => {
  for (const [refresh, issue, scopes, advertised] of [
    [undefined, '1', 12, false], [['1', '1'], '1', 12, false], ['0', '1', 12, false],
    ['1', undefined, 12, false], ['1', '1', 4, true], ['1', '1', 8, true],
  ]) {
    const relay = await fixture(t, () => assert.fail('ineligible refresh must not reach Relay'), undefined,
      { directConsentRefreshHeader: refresh, scopes }, true, false, undefined, undefined, undefined, undefined, '1', issue);
    const mailbox = await relay.open();
    assert.equal(mailbox.supportsDirectConsentRefresh, advertised);
    const guard = { withSend: handoff => handoff() };
    await assert.rejects(mailbox.issueDirectConsentRefresh({ digest: hexId('a') }, guard), denied);
    await assert.rejects(mailbox.confirmDirectConsentRefresh({ digest: hexId('b'), anchorDigest: hexId('a') }, guard), denied);
    assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
    mailbox.close();
  }
});

test('direct consent refresh rejects an old digest, invalid route expiry or mismatched roster heads', async t => {
  const digest = hexId('a');
  const base = { digest: hexId('b'), peerProfileId: hexId('e'), peerDeviceId: hexId('f'),
    challengeExpiresAtMs: 1_800_000_001_000, localRosterHead: hexId('5'), peerRosterHead: hexId('6') };
  const valid = { ...base, routeExpiresAtMs: 1_800_000_002_000 };
  const { localRosterHead: _local, peerRosterHead: _peer, ...missingHeads } = valid;
  for (const replyBody of [base, { ...base, routeExpiresAtMs: base.challengeExpiresAtMs },
    { ...valid, digest }, missingHeads, { ...valid, localRosterHead: hexId('7') }, { ...valid, peerRosterHead: 'bad' }]) {
    const relay = await fixture(t, (input, response, reply) => {
      assert.deepEqual(input, { op: 'issueDirectConsentRefresh', digest });
      reply(response, 200, replyBody);
      return true;
    }, undefined, { directConsentRefreshHeader: '1' }, true, false, undefined, undefined, undefined, undefined, '1', '1');
    const mailbox = await relay.open();
    await assert.rejects(mailbox.issueDirectConsentRefresh({ digest }, { withSend: handoff => handoff() }), protocol);
    mailbox.close();
  }
});

function signedRefreshRosters(count = 3, additionalDevices = []) {
  const root = generateKeyPairSync('ed25519');
  const writer = generateKeyPairSync('ed25519');
  const rootKey = root.publicKey.export({ format: 'jwk' }).x;
  const writerKey = writer.publicKey.export({ format: 'jwk' }).x;
  const writerDevice = createHash('sha256').update(Buffer.from(writerKey, 'base64url')).digest('hex');
  const approval = { writerDevice, writerKey, afterRevision: 0, afterDigest: '', formerAuthority: '',
    validUntilMs: 1_800_000_010_000 };
  const authorityFrame = friendsRosterWriterFrame(rootKey, approval);
  const authoritySignature = sign(null, authorityFrame, root.privateKey);
  approval.signature = authoritySignature.toString('base64url');
  const authority = createHash('sha256').update(authorityFrame).update(authoritySignature).digest('hex');
  let head = '';
  return Array.from({ length: count }, (_, index) => {
    const extras = typeof additionalDevices === 'function' ? additionalDevices(index) : additionalDevices;
    const record = { revision: index + 1, predecessor: head, expiresAtMs: 1_800_000_005_000,
      devices: [{ deviceId: writerDevice, deviceKey: writerKey }, ...extras].sort((a, b) => a.deviceId < b.deviceId ? -1 : 1) };
    const frame = friendsRosterRecordFrame(rootKey, authority, record);
    const signature = sign(null, frame, writer.privateKey);
    record.signature = signature.toString('base64url');
    head = createHash('sha256').update(frame).update(signature).digest('hex');
    return { head, proof: { version: 2, root: rootKey, approval, record }, rootPrivateKey: root.privateKey, devicePrivateKey: writer.privateKey };
  });
}

test('refresh roster lookup supplies the exact signed path for a known head and returns empty history when current', async t => {
  const [first, next, current] = signedRefreshRosters();
  const known = { digest: hexId('a'), knownRevision: 1, knownHead: first.head };
  const alreadyCurrent = { ...known, knownRevision: 3, knownHead: current.head };
  const history = { roster: current.proof, chain: [first.proof, next.proof] };
  const unchanged = { ...history, chain: [] };
  const relay = await fixture(t, (input, response, reply) => {
    assert.deepEqual(input, { op: 'getDirectConsentRefreshRoster', ...(input.knownRevision === 1 ? known : alreadyCurrent) });
    reply(response, 200, input.knownRevision === 1 ? history : unchanged);
    return true;
  }, undefined, { directConsentRefreshHeader: '1', directConsentRefreshRosterHeader: '1' }, true, false,
  undefined, undefined, undefined, undefined, '1', '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsDirectConsentRefreshRoster, true);
  const guard = { withSend: handoff => handoff() };
  for (const input of [{ ...known, digest: 'bad' }, { ...known, knownRevision: 0 }, { ...known, knownRevision: 1.5 },
    { ...known, knownRevision: Number.MAX_SAFE_INTEGER + 1 }, { ...known, knownHead: hexId('B') },
    { ...known, peerDeviceId: hexId('9') }]) await assert.rejects(mailbox.getDirectConsentRefreshRoster(input, guard), invalid);
  await assert.rejects(mailbox.getDirectConsentRefreshRoster(known), invalid);
  await assert.rejects(mailbox.getDirectConsentRefreshRoster(known, {
    withSend() { throw Object.assign(new Error('local fence'), denied); },
  }), denied);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
  const draft = { ...known };
  const reply = await mailbox.getDirectConsentRefreshRoster(draft, { withSend(handoff) {
    draft.knownHead = hexId('e');
    draft.knownRevision = 3;
    handoff();
  } });
  assert.deepEqual(reply, history);
  assert.ok(Object.isFrozen(reply) && Object.isFrozen(reply.roster.record.devices) && Object.isFrozen(reply.chain));
  assert.deepEqual(await mailbox.getDirectConsentRefreshRoster(alreadyCurrent, guard), unchanged);
});

test('refresh roster lookup requires explicit capability and both direct scopes', async t => {
  const input = { digest: hexId('a'), knownRevision: 1, knownHead: hexId('b') };
  for (const [roster, refresh, scopes, advertised] of [
    [undefined, '1', 12, false], [['1', '1'], '1', 12, false], ['1', undefined, 12, false],
    ['1', '1', 4, true], ['1', '1', 8, true],
  ]) {
    const relay = await fixture(t, () => assert.fail('ineligible roster lookup must not reach Relay'), undefined,
      { directConsentRefreshHeader: refresh, directConsentRefreshRosterHeader: roster, scopes },
      true, false, undefined, undefined, undefined, undefined, '1', '1');
    const mailbox = await relay.open();
    assert.equal(mailbox.supportsDirectConsentRefreshRoster, advertised);
    await assert.rejects(mailbox.getDirectConsentRefreshRoster(input, friendTargetGuard), denied);
    assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
    mailbox.close();
  }
});

test('refresh roster lookup rejects a missing, forked, oversized or unrooted chain', async t => {
  const signed = signedRefreshRosters(18);
  const [first, next, current] = signed;
  const known = { digest: hexId('a'), knownRevision: 1, knownHead: first.head };
  const history = { roster: current.proof, chain: [first.proof, next.proof] };
  const [otherRoot] = signedRefreshRosters(1);
  for (const [input, body] of [
    [{ ...known, knownHead: hexId('b') }, history],
    [known, { ...history, chain: [first.proof] }],
    [known, { ...history, chain: [otherRoot.proof, next.proof] }],
    [known, { ...history, roster: { ...current.proof, record: { ...current.proof.record, predecessor: hexId('b') } } }],
    [known, { roster: signed.at(-1).proof, chain: signed.slice(0, -1).map(({ proof }) => proof) }],
    [{ ...known, knownRevision: 3, knownHead: hexId('b') }, { roster: current.proof, chain: [] }],
  ]) {
    const relay = await fixture(t, (_input, response, reply) => { reply(response, 200, body); return true; }, undefined,
      { directConsentRefreshHeader: '1', directConsentRefreshRosterHeader: '1' },
      true, false, undefined, undefined, undefined, undefined, '1', '1');
    const mailbox = await relay.open();
    await assert.rejects(mailbox.getDirectConsentRefreshRoster(input, friendTargetGuard), protocol);
    await assert.rejects(mailbox.getDirectConsentRefreshRoster(input, friendTargetGuard), closed);
  }
});

function resolutionProfile(deviceId) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const root = publicKey.export({ format: 'jwk' }).x;
  return { root, privateKey, profileId: friendsProfileIdForRoot(root), deviceId, registrationId: 15 };
}

function resolutionStorage(t, localProfileId, timeline = false, persisted = new Map()) {
  let working;
  const list = (prefix, before, limit) => [...working]
    .filter(([key]) => key.startsWith(prefix) && (!before || key < prefix + before))
    .sort(([left], [right]) => (right > left) - (right < left)).slice(0, limit)
    .map(([key, value]) => [key.slice(prefix.length), Buffer.from(value)]);
  const storage = new DMTransactionalState({
    begin() { working = new Map(persisted); },
    commit() {
      persisted.clear();
      for (const [key, value] of working) persisted.set(key, value);
      working = undefined;
    },
    rollback() { working = undefined; },
    get(key) { return working.has(key) ? Buffer.from(working.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && working.has(key)) throw new Error('duplicate fixture key');
      working.set(key, Buffer.from(value));
    },
    remove(key) { working.delete(key); },
    close() {},
    ...(timeline && { listInbox: list,
      listConversationTimeline: (owner, peer, before, limit) => list(`timeline.${owner}.${peer}.`, before, limit) }),
  }, localProfileId);
  t.after(() => storage.close());
  return storage;
}

test('explicit temporary sibling reactivation installs only the exact committed route, including after a lost reply', async t => {
  const peer = resolutionProfile(hexId('a'));
  const predecessor = hexId('b');
  const successor = hexId('c');
  const nowMs = Date.now();
  const challengeExpiresAtMs = nowMs + 10_000;
  const routeExpiresAtMs = nowMs + 20_000;
  const peerRosterHead = hexId('d');
  let voted = false;
  let held = false;
  let advertised;
  let commit = false;
  let loseReply = false;
  let observedAt = nowMs;
  let votes = 0;
  let lookupReceiveRevision = 12;
  const relay = await fixture(t, ({ op, ...body }, response, reply) => {
    assert.equal(held, false, 'Relay replies are never awaited while holding the local authority');
    switch (op) {
      case 'getTemporarySiblingReactivationEligibility':
        assert.deepEqual(body, { digest: predecessor });
        reply(response, 200, { eligible: true });
        break;
      case 'issueTemporarySiblingReactivation':
        assert.deepEqual(body, { digest: predecessor });
        reply(response, 200, { digest: successor, peerProfileId: peer.profileId, peerDeviceId: peer.deviceId,
          challengeExpiresAtMs, routeExpiresAtMs, localRosterHead: relay.expected.rosterHead, peerRosterHead });
        break;
      case 'confirmTemporarySiblingReactivation':
        assert.deepEqual(body, { anchorDigest: predecessor, digest: successor, signature });
        voted = true;
        votes++;
        if (loseReply) { response.destroy(); break; }
        reply(response, 200, { committed: commit });
        break;
      case 'lookupDirectConsent':
        assert.equal(commit, true);
        assert.deepEqual(body, { digest: successor });
        reply(response, 200, { active: true, sendRevision: 10, receiveRevision: lookupReceiveRevision, expiresAtMs: routeExpiresAtMs });
        break;
      default:
        assert.fail(op);
    }
    return true;
  }, undefined, { relayStorageHeader: 'volatile', temporarySiblingRosterHeader: '1',
    temporarySiblingReactivationHeader: () => advertised },
  true, false, undefined, undefined, undefined, undefined, '1', '1', undefined, '1', '1', '1');
  const { relayId, generationId, profileId, deviceId, rosterHead, fingerprint } = relay.expected;
  const temporaryRoom = { serverId: '4'.repeat(32), authorityId: hexId('e'), relayId, generationId };
  const friendSinceMs = nowMs - 50_000;
  const pair = { localProfileId: profileId, peerProfileId: peer.profileId, blocked: false, closedThroughMs: 0,
    revision: 1, changedAtMs: friendSinceMs, friendSinceMs,
    requests: [{ requestId: hexId('8'), requestDigest: hexId('9'), senderProfileId: profileId,
      recipientProfileId: peer.profileId, issuedAtMs: friendSinceMs - 5000, expiresAtMs: nowMs + 60_000, status: 'accepted' }] };
  const storage = resolutionStorage(t, profileId);
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  assert.equal(await pairs.compareAndSetPair(profileId, peer.profileId, null, { peerRoot: peer.root, peerTrust: 'tofu', pair }), true);
  const verified = { localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peer.profileId, peerDeviceId: peer.deviceId,
    peerRoot: peer.root, episodeId: acceptedFriendsEpisode(pair, profileId, peer.profileId), temporaryRoom,
    rosterHeads: { localRosterHead: rosterHead, peerRosterHead }, digest: predecessor, sendRevision: 9, receiveRevision: 11,
    expiresAtMs: nowMs - 1000, pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 4)]).toString('base64url'), siblingRole: 'initiator' };
  assert.equal(await storage.transaction(tx => saveTemporarySiblingRouteFromTransaction(tx, { storage, verified,
    pair: { friendSinceMs, pairRevision: pair.revision }, nowMs: nowMs - 2000 })), true);
  const signal = new AbortController().signal;
  let stillApproved = true;
  const input = { storage, signal, requireCurrent: () => stillApproved, temporaryRoom, predecessor, localProfileId: profileId,
    localDeviceId: deviceId, peerProfileId: peer.profileId, peerDeviceId: peer.deviceId };
  const scope = { origin: relay.origin, fingerprint, relayId, generationId, profileId, deviceId };
  const peerDevice = { rosterHead: peerRosterHead, deviceKey: hexId('8'), expiresAtMs: nowMs + 60_000 };
  const createControl = () => createNativeTemporarySiblingReactivation({ clock: () => observedAt,
    devices: { async signTemporarySiblingReactivation({ offer, expected, reviewedDigest, withCurrent }) {
      assert.equal(held, false);
      assert.equal(expected.digest, predecessor);
      assert.equal(offer.digest, reviewedDigest);
      return withCurrent(current => current() ? signature : null);
    } },
    rosters: { readStoredProof: async () => ({ roster: true }), readCurrentDevice: async () => peerDevice,
      async useCurrentDevice(input, work) {
        assert.equal(input.deviceId, peer.deviceId);
        assert.equal(held, true);
        return work(peerDevice);
      } },
    async acquireRoom({ expected, expectedRosterHead, signal, requireCurrent }) {
      assert.deepEqual(expected, temporaryRoom);
      assert.equal(expectedRosterHead, rosterHead);
      const current = new AbortController();
      const currentSignal = AbortSignal.any([signal, current.signal]);
      return { route: { origin: relay.origin, tlsFingerprint: fingerprint, relayId, generationId }, scope,
        authorityId: temporaryRoom.authorityId, rosterHead, expiresAtMs: nowMs + 60_000, signal: currentSignal,
        requireCurrent: () => !currentSignal.aborted && requireCurrent(),
        ...relay.options(),
        async withAuthority(work) {
          assert.equal(held, false);
          held = true;
          try { return await work(() => !currentSignal.aborted && requireCurrent()); } finally { held = false; }
        },
        release: () => current.abort() };
    },
  });
  const control = createControl();
  const snapshot = () => storage.transaction(tx => tx.getState('friends-temporary-sibling-route', profileId));
  const before = await snapshot();
  for (const header of [undefined, ['1', '1']]) {
    advertised = header;
    assert.equal(await control.prepare(input), null);
  }
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish', 'begin', 'finish']);
  advertised = '1';
  assert.equal(await control.prepare({ ...input, temporaryRoom: { ...temporaryRoom, generationId: hexId('f') } }), null);
  const prepared = await control.prepare(input);
  assert.equal(prepared.status, 'offered');
  assert.equal(prepared.predecessor, predecessor);
  assert.equal(prepared.digest, successor);
  assert.equal(await control.confirm({ ...prepared }, () => assert.fail('an unbranded offer cannot be approved')), null);
  assert.equal(await control.confirm(prepared, () => false), null);
  assert.equal(await control.confirm(prepared, () => {
    stillApproved = false;
    return true;
  }), null);
  assert.equal(voted, false);
  stillApproved = true;
  const approve = async offer => {
    assert.equal(held, false, 'the confirmation runs outside native leases');
    assert.equal(offer, prepared);
    return true;
  };
  assert.deepEqual(await control.confirm(prepared, approve), { status: 'waiting' });
  assert.deepEqual(await snapshot(), before);
  assert.ok(await storage.transaction(tx => readTemporarySiblingReactivationRouteFromTransaction(tx, { ...input, nowMs })));
  const otherRoute = { ...verified, peerDeviceId: hexId('f'), digest: hexId('1'), expiresAtMs: nowMs + 40_000 };
  assert.equal(await storage.transaction(tx => saveTemporarySiblingRouteFromTransaction(tx, { storage, verified: otherRoute,
    pair: { friendSinceMs, pairRevision: pair.revision }, nowMs })), true);
  const whileWaiting = await snapshot();
  assert.ok(await storage.transaction(tx => readTemporarySiblingReactivationRouteFromTransaction(tx, { ...input, nowMs })),
    'admitting another device must retain the expired scope of a still-recoverable approval');
  commit = true;
  lookupReceiveRevision = 13;
  assert.equal(await control.confirm(prepared, approve), null, 'changed successor revision is not safe to report as committed');
  assert.deepEqual(await snapshot(), whileWaiting);
  lookupReceiveRevision = 12;
  loseReply = true;
  assert.equal(await control.confirm(prepared, approve), null);
  assert.deepEqual(await snapshot(), whileWaiting, 'a lost vote reply cannot grant a route');
  const votesBeforeResume = votes;
  observedAt = challengeExpiresAtMs + 1;
  const interrupted = { transaction: (work, beforeCommit) => storage.transaction(work, beforeCommit && (() => {
    beforeCommit();
    throw new Error('injected failure after the replacement writes');
  })) };
  assert.equal(await createControl().resume({ ...input, storage: interrupted }), null);
  assert.deepEqual(await snapshot(), whileWaiting, 'a failed replacement keeps the prior protected snapshot');
  assert.ok(await storage.transaction(tx => tx.getState('friends-temp-renewal-approval',
    [profileId, deviceId, predecessor].join('.'))));
  assert.deepEqual(await createControl().resume(input), { status: 'committed', predecessor, digest: successor,
    sendRevision: 10, receiveRevision: 12, expiresAtMs: routeExpiresAtMs });
  assert.equal(votes, votesBeforeResume, 'an expired challenge permits only an exact committed lookup');
  const { routes } = JSON.parse((await snapshot()).toString('utf8'));
  assert.equal(routes.length, 2);
  assert.deepEqual(routes.find(route => route.digest === successor), { ...JSON.parse(before.toString('utf8')).routes[0], digest: successor, sendRevision: 10,
    receiveRevision: 12, expiresAtMs: routeExpiresAtMs });
  assert.deepEqual(routes.find(route => route.digest === otherRoute.digest),
    JSON.parse(whileWaiting.toString('utf8')).routes.find(route => route.digest === otherRoute.digest));
  assert.equal(await createControl().resume(input), null, 'the consumed approval cannot install twice');
  assert.equal(await storage.transaction(tx => tx.getState('friends-temp-renewal-approval',
    [profileId, deviceId, predecessor].join('.'))), null);
  const source = await pairs.readPair(profileId, peer.profileId);
  const closed = applyFriendshipEvent({ localProfileId: profileId, peerProfileId: peer.profileId, previous: source.pair,
    maximumRequests: 1, nowMs, event: { kind: 'block', actorProfileId: profileId, expectedRevision: pair.revision } }).nextState;
  assert.equal(await pairs.compareAndSetPair(profileId, peer.profileId, source, { ...source, pair: closed }), true);
  assert.equal(await control.confirm(prepared, () => assert.fail('a closed episode has no live approval')), null);
});

for (const mode of ['unseen roster', 'stale roster', 'device absent from stale roster']) test(`temporary sibling collects its exact notice, resumes a lost accept and verifies ${mode}`, async t => {
  const at = 1_800_000_000_000;
  let now = at;
  const clock = () => now;
  const cachedRoster = mode !== 'unseen roster';
  const own = resolutionProfile(hexId('a'));
  const sourceKeys = generateKeyPairSync('ed25519');
  const sourceKey = sourceKeys.publicKey.export({ format: 'jwk' }).x;
  const sourceDeviceId = createHash('sha256').update(Buffer.from(sourceKey, 'base64url')).digest('hex');
  const newContactKeys = generateKeyPairSync('ed25519');
  const newContactKey = newContactKeys.publicKey.export({ format: 'jwk' }).x;
  const newContactDeviceId = createHash('sha256').update(Buffer.from(newContactKey, 'base64url')).digest('hex');
  const missingDevice = mode === 'device absent from stale roster';
  const [olderContact, contact] = signedRefreshRosters(2, index => index && missingDevice
    ? [{ deviceId: newContactDeviceId, deviceKey: newContactKey }] : []);
  const peerRoot = contact.proof.root;
  const peerProfileId = friendsProfileIdForRoot(peerRoot);
  const peerDeviceId = missingDevice ? newContactDeviceId : contact.proof.approval.writerDevice;
  const signalKey = index => Buffer.concat([Buffer.of(5), Buffer.alloc(32, index)]).toString('base64url');
  const ownHead = hexId('5');
  const sourceSignal = signFriendsSignalIdentityProof({ profileId: own.profileId, deviceId: sourceDeviceId, rosterHead: ownHead,
    signalPublicKey: signalKey(31), devicePrivateKey: sourceKeys.privateKey });
  const ownSignal = signFriendsSignalIdentityProof({ profileId: own.profileId, deviceId: own.deviceId, rosterHead: ownHead,
    signalPublicKey: signalKey(32), devicePrivateKey: own.privateKey });
  const remoteSignal = signFriendsSignalIdentityProof({ profileId: peerProfileId, deviceId: peerDeviceId, rosterHead: contact.head,
    signalPublicKey: signalKey(33), devicePrivateKey: missingDevice ? newContactKeys.privateKey : contact.devicePrivateKey });
  const api = { PublicKey: { deserialize: bytes => ({ serialize: () => Buffer.from(bytes) }) }, CiphertextMessageType: { Whisper: 2 } };
  const storage = resolutionStorage(t, own.profileId);
  const request = preparePrivateFriendRequest({ requestId: hexId('d'), senderProfileId: own.profileId, senderRoot: own.root,
    recipientProfileId: peerProfileId, issuedAtMs: at - 100, expiresAtMs: at + 100 });
  const requestProof = { ...request.proof, signature: sign(null, request.frame, own.privateKey).toString('base64url') };
  const checked = await verifyPrivateFriendRequest({ proof: requestProof, expectedSenderProfileId: own.profileId,
    expectedRecipientProfileId: peerProfileId, pinnedSenderRoot: own.root, nowMs: at - 40 });
  const verifiedRequest = { ...checked.request, expiresAtMs: requestProof.expiresAtMs };
  const response = preparePrivateFriendResolution({ request: verifiedRequest, kind: 'accept', actorProfileId: peerProfileId,
    actorRoot: peerRoot, issuedAtMs: at - 20 });
  const acceptance = { ...response.proof, signature: sign(null, response.frame, contact.rootPrivateKey).toString('base64url') };
  const pairScope = { localProfileId: own.profileId, peerProfileId, policy: 'codes-only', maximumRequests: 2 };
  const pending = applyFriendshipEvent({ ...pairScope, previous: null, nowMs: at - 40,
    event: { kind: 'request', actorProfileId: own.profileId, request: verifiedRequest, proofKind: 'targeted-friend-code' } }).nextState;
  const accepted = applyFriendshipEvent({ ...pairScope, previous: pending, nowMs: at - 10, event: acceptance }).nextState;
  const episodeId = acceptedFriendsEpisode(accepted, own.profileId, peerProfileId);
  const room = { serverId: '4'.repeat(32), authorityId: hexId('e'), relayId: hexId('1'), generationId: hexId('2') };
  const attemptId = temporarySiblingAttemptId(episodeId, room, { profileId: peerProfileId, deviceId: peerDeviceId, rosterHead: contact.head },
    { profileId: own.profileId, deviceId: sourceDeviceId, rosterHead: ownHead }, own.deviceId);
  assert.notEqual(attemptId, temporarySiblingAttemptId(hexId('f'), room, { profileId: peerProfileId, deviceId: peerDeviceId, rosterHead: contact.head },
    { profileId: own.profileId, deviceId: sourceDeviceId, rosterHead: ownHead }, own.deviceId));
  let notice = { attemptId, ticket: hexId('6'), peerProfileId, peerDeviceId, expiresAtMs: at + 300 };
  let offer = { state: 'ready', digest: hexId('7'), peerProfileId, peerDeviceId, challengeExpiresAtMs: at + 300,
    routeExpiresAtMs: at + 3000 };
  let replacementPending = false;
  let acceptCount = 0;
  let approved = false;
  let active = false;
  const revocations = [];
  const relay = await fixture(t, (input, response, reply) => {
    switch (input.op) {
      case 'listSiblingConsentRequests': reply(response, 200, { items: !acceptCount || replacementPending ? [notice] : [] }); break;
      case 'acceptSiblingConsent':
        assert.deepEqual(input, { op: input.op, attemptId, ticket: notice.ticket });
        if (++acceptCount === 1) response.destroy();
        else { replacementPending = false; reply(response, 200, offer); }
        break;
      case 'getTemporarySiblingConsentRoster':
        assert.deepEqual(input, { op: input.op, digest: offer.digest,
          knownRevision: cachedRoster ? olderContact.proof.record.revision : 0, knownHead: cachedRoster ? olderContact.head : '' });
        reply(response, 200, { roster: contact.proof, chain: cachedRoster ? [olderContact.proof] : [] });
        break;
      case 'publishIdentity':
        assert.equal(approved, true);
        assert.equal(input.signalPublicKey, ownSignal.signalPublicKey);
        reply(response, 200, { ok: true });
        break;
      case 'lookupDirectConsent':
        assert.equal(input.digest, offer.digest);
        reply(response, 200, active ? { active, sendRevision: 9, receiveRevision: 10, expiresAtMs: offer.routeExpiresAtMs } : { active });
        break;
      case 'confirmDirectConsent':
        assert.equal(approved, true);
        assert.equal(input.digest, offer.digest);
        reply(response, 200, { committed: false });
        break;
      case 'getConsentSignalIdentity': reply(response, 200, { proof: remoteSignal }); break;
      case 'invalidateDirectConsent':
        assert.equal(input.digest, offer.digest);
        revocations.push(input.requestId);
        active = false;
        if (revocations.length === 1) response.destroy();
        else reply(response, 200, { ok: true });
        break;
      default: assert.fail(input.op);
    }
    return true;
  }, undefined, { profileId: own.profileId, deviceId: own.deviceId, rosterHead: ownHead, relayStorageHeader: 'volatile',
    temporarySiblingRosterHeader: '1' }, true, false, undefined, undefined, undefined, undefined, '1', '1', undefined, '1', '1');
  const route = { origin: relay.origin, tlsFingerprint: relay.expected.fingerprint, relayId: room.relayId, generationId: room.generationId };
  const signal = AbortSignal.timeout(6000);
  const capability = issueTemporaryOwnDeviceSyncCapability({ profileId: own.profileId, deviceId: own.deviceId, role: 'recipient', api, clock,
    peerDevice: { deviceId: sourceDeviceId, deviceKey: sourceKey, rosterHead: ownHead, expiresAtMs: at + 5000 },
    transport: { route }, permission: { rosterHead: ownHead, routeRevision: 2, expiresAtMs: at + 5000, peerSignalProof: sourceSignal },
    requireCurrent: () => !signal.aborted, withCurrent: work => work(() => !signal.aborted),
    decisionOwnerDeviceId: sourceDeviceId, friendshipCategoryApproved: true, approvalDigest: hexId('0') });
  assert.ok(capability);
  const ctx = capability.context;
  const hash = value => createHash('sha256').update(value).digest('hex');
  const consentBinding = readOwnDeviceSyncAuthority(capability).consentBinding;
  const forward = hash(JSON.stringify(['pawtalk-own-device-temporary-bootstrap-v2', own.profileId, sourceDeviceId, own.deviceId,
    ownHead, room.relayId, room.generationId, ctx.routeRevision, ctx.expiresAtMs, consentBinding]));
  const fixtureReply = Buffer.from([1, 2]);
  const bootstrap = { version: 1, forward, reverse: hexId('f'), peerSignalKey: hash(Buffer.from(sourceSignal.signalPublicKey, 'base64url')),
    initiator: false, expiresAtMs: at + 4000, permissionExpiresAtMs: ctx.expiresAtMs, attemptId: null,
    first: { envelopeId: hexId('3'), digest: hexId('4') }, reply: { envelopeId: hexId('5'), digest: hash(fixtureReply),
      ciphertext: fixtureReply.toString('base64'), accepted: true }, ready: true };
  const stateKey = [own.profileId, ...[sourceDeviceId, own.deviceId].sort(), temporaryOwnDeviceStateBinding(ctx, consentBinding)].join('.');
  await storage.transaction(async tx => {
    await tx.putState('own-device-signal-bootstrap', stateKey, Buffer.from(JSON.stringify(bootstrap)));
    assert.deepEqual(await stageFriendsRelationshipEvidenceFromTransaction(tx, { storage, localProfileId: own.profileId,
      peerProfileId, localRoot: own.root, peerRoot, context: { ...ctx.temporaryRoom, senderDeviceId: sourceDeviceId,
        recipientDeviceId: own.deviceId, rosterHead: ownHead, routeRevision: ctx.routeRevision }, nowMs: at, expiresAtMs: at + 1000,
      evidence: { episodeId, requests: [{ request: requestProof, acceptance }] } }), { status: 'staged' });
  });
  const checkpointRecords = new Map();
  const checkpoints = new DMRosterCheckpointStore({ async load(key) { return checkpointRecords.get(key) ?? null; },
    async save(key, value) { checkpointRecords.set(key, value); } });
  const observedRosters = new DMRosterReader(checkpoints);
  if (cachedRoster) assert.equal((await observedRosters.observe({ localProfileId: own.profileId, pinnedRoot: peerRoot,
    proof: olderContact.proof, nowMs: at })).decision, 'accepted');
  const rosters = {
    readStoredProof: input => input.pinnedRoot === own.root ? contact.proof : observedRosters.readStoredProof(input),
    readCurrentDevice: input => observedRosters.readCurrentDevice(input),
    readCheckpoint: input => observedRosters.readCheckpoint(input),
    useCurrentDevice: (input, work) => observedRosters.useCurrentDevice(input, work),
    observe: input => observedRosters.observe(input),
    observeChain: input => observedRosters.observeChain(input),
  };
  const { openTLS, signChallenge } = relay.options();
  let choiceHeld = false;
  let selected = true;
  async function acquireRoom({ ownDevicePeerId, expected, requireCurrent }) {
    if (ownDevicePeerId !== undefined) assert.equal(ownDevicePeerId, sourceDeviceId);
    assert.equal(expected.authorityId, room.authorityId);
    assert.equal(expected.relayId, room.relayId);
    assert.equal(expected.generationId, room.generationId);
    const release = new AbortController();
    return { route, scope: { profileId: own.profileId, deviceId: own.deviceId, origin: route.origin, fingerprint: route.tlsFingerprint },
      authorityId: room.authorityId, rosterHead: ownHead,
      ownDevicePeer: { deviceId: sourceDeviceId, rosterHead: ownHead }, signal: AbortSignal.any([signal, release.signal]), expiresAtMs: at + 5000,
      openTLS, signChallenge, requireCurrent, withAuthority: work => {
        if (ownDevicePeerId !== undefined) assert.equal(choiceHeld, true, 'room authority must be inside own-device choice');
        return work(requireCurrent);
      }, release: () => release.abort() };
  }
  const nativeDevices = { get: async () => own, issueSignalIdentityProof: async () => ownSignal };
  const adapter = createNativeTemporarySiblingConsent({ rosters, api, clock, devices: nativeDevices, acquireRoom });
  const input = { storage, temporaryRoom: room, capability, localRoot: own.root, peerRoot, peerDeviceId, signal, requireCurrent: () => true,
    async withOwnSelection(work) {
      if (!selected) return null;
      assert.equal(choiceHeld, false);
      choiceHeld = true;
      try { return await work(); } finally { choiceHeld = false; }
    } };
  assert.equal(await adapter.collect({ ...input, withOwnSelection: undefined }), null);
  assert.equal(relay.seen.length, 0);
  assert.equal(await adapter.collect(input), null, 'lost accept response left no usable route');
  const noticeOnlyRecovery = mode === 'stale roster';
  if (noticeOnlyRecovery) {
    now = notice.expiresAtMs;
    const originalNotice = notice;
    replacementPending = true;
    for (const candidate of [{ ...originalNotice, expiresAtMs: now + 300 },
      { ...originalNotice, attemptId: hexId('a'), ticket: hexId('8'), expiresAtMs: now + 300 }]) {
      notice = candidate;
      assert.equal(await adapter.collect(input, () => assert.fail('an unrelated ticket must not prompt for approval')), null);
      assert.equal(acceptCount, 1);
    }
    notice = { ...originalNotice, ticket: hexId('8'), expiresAtMs: now + 300 };
    offer = { ...offer, digest: hexId('9'), challengeExpiresAtMs: now + 300 };
  }
  assert.equal(await adapter.collect(input, () => false), null, 'declined local approval left no usable route');
  assert.equal(relay.seen.some(event => event.op === 'confirmDirectConsent'), false);
  if (!cachedRoster) {
    now = offer.challengeExpiresAtMs + 1;
    notice = { ...notice, ticket: hexId('8'), expiresAtMs: now + 300 };
    offer = { ...offer, digest: hexId('9'), challengeExpiresAtMs: now + 300 };
    replacementPending = true;
  }
  assert.deepEqual(await adapter.collect(input, () => { approved = true; return true; }), { status: 'waiting' });
  assert.equal(relay.seen.filter(event => event.op === 'listSiblingConsentRequests').length, noticeOnlyRecovery ? 4 : cachedRoster ? 1 : 2);
  assert.equal(relay.seen.filter(event => event.op === 'getTemporarySiblingConsentRoster').length, 1);
  assert.equal(acceptCount, cachedRoster ? 2 : 3);
  active = true;
  const candidate = await adapter.collect(input);
  const brand = readNativeTemporarySiblingConsent(candidate);
  assert.equal(brand?.episodeId, episodeId);
  assert.equal(brand?.pin, remoteSignal.signalPublicKey);
  assert.equal(brand?.sendRevision, 9);
  assert.equal(brand?.receiveRevision, 10);
  assert.equal(readNativeTemporarySiblingConsent({ ...candidate }), null);
  assert.equal(await candidate.revalidate(), true);
  selected = false;
  assert.equal(await candidate.revalidate(), false, 'an unchanged capability cannot bypass replaced local choice');
  selected = true;
  active = false;
  assert.equal(await candidate.revalidate(), false);
  const pair = new FriendsPairStore({ storage, localProfileId: own.profileId });
  assert.equal(await pair.readPair(own.profileId, peerProfileId), null, 'a transport brand alone never installs a contact');
  active = true;
  assert.deepEqual(await installVerifiedTemporarySiblingRelationship({ storage, candidate, ownDevice: capability,
    localRoot: own.root, signal, requireCurrent: () => true, clock }), { status: 'installed' });
  candidate.release();
  assert.equal(readNativeTemporarySiblingConsent(candidate), null);
  const installed = await pair.readPair(own.profileId, peerProfileId);
  assert.equal(acceptedFriendsEpisode(installed.pair, own.profileId, peerProfileId), episodeId);
  const { createTemporarySiblingDispatcher } = await import('../electron/friends-temporary-sibling-dispatch.cjs');
  const publications = [];
  let dispatchCurrent = true;
  const dispatcher = createTemporarySiblingDispatcher({ identity: { get: () => ({ profileId: own.profileId, profileKey: own.root }) },
    devices: nativeDevices, rosters, sibling: { request: () => assert.fail('receiver should not originate its own sibling offer') }, clock,
    publishReceiverPreKey(input) {
      assert.equal(input.requireCurrent(), true);
      publications.push([input.profileId, input.deviceId, input.temporaryRoom.generationId, input.rosterHead]);
      return publications.length > 1;
    } })({ storage, profileId: own.profileId, signal, requireCurrent: () => dispatchCurrent });
  await dispatcher.poll();
  await dispatcher.poll();
  dispatchCurrent = false;
  await dispatcher.poll();
  assert.deepEqual(publications, Array.from({ length: 2 }, () => [own.profileId, own.deviceId, room.generationId, brand.rosterHeads.localRosterHead]));
  assert.equal(await storage.transaction(tx => readFirstContactReturnFromTransaction(tx, { localProfileId: own.profileId,
    peerProfileId, localDeviceId: own.deviceId, requestId: requestProof.requestId, direction: 'outgoing' }, at)), null);
  const direct = createNativeTemporaryDirectRoute({ rosters, api, clock, devices: nativeDevices, acquireRoom, membership: {} });
  const directInput = { storage, signal, profileId: own.profileId, peerId: peerProfileId, peerDeviceId, temporaryRoom: room,
    requireCurrent: () => true, expectedPairRevision: installed.pair.revision, friendSinceMs: installed.pair.friendSinceMs };
  const reopened = await direct.acquireRoute(directInput);
  assert.ok(reopened);
  assert.equal(reopened.pin, remoteSignal.signalPublicKey);
  assert.equal(reopened.context.siblingRole, 'receiver');
  reopened.release();
  assert.deepEqual(await direct.withTextRecipients(directInput, ({ targets }) => targets.map(target =>
    [target.peerDeviceId, target.siblingRole, target.pin])), missingDevice
    ? { status: 'temporary-devices-unavailable' } : [[peerDeviceId, 'receiver', remoteSignal.signalPublicKey]]);
  const discovered = Promise.withResolvers();
  const inbox = createTemporaryFriendsDirectInbox({ api, devices: nativeDevices, acquireRoute: direct.acquireRoute, clock });
  const stop = inbox.subscribeRoutes({ profileId: own.profileId, deviceId: own.deviceId, storage, signal,
    requireCurrent: () => true, replaceRoutes: discovered.resolve });
  try { assert.equal((await discovered.promise).length, 1, 'reopened sibling room reaches the ordinary Inbox subscription'); }
  finally { stop(); }
  active = false;
  assert.equal(await direct.acquireRoute(directInput), null, 'persisted candidate does not survive remote revocation');

  const { createTemporarySiblingRevoker } = await import('../electron/friends-temporary-sibling-revocation.cjs');
  const { listHistoricalTemporarySiblingRoutesFromTransaction, listRetiredTemporarySiblingRoutesFromTransaction } =
    await import('../electron/friends-temporary-sibling-route-store.cjs');
  const revoke = createTemporarySiblingRevoker({ rosters, devices: nativeDevices, membership: {}, acquireRoom, clock });
  const retiredScope = () => ({ storage, localProfileId: own.profileId, localDeviceId: own.deviceId, nowMs: clock() });
  const [storedRoute] = await storage.transaction(tx => listHistoricalTemporarySiblingRoutesFromTransaction(tx,
    { ...retiredScope(), peerProfileId, episodeId }));
  assert.ok(storedRoute);
  const revokeInput = { storage, route: storedRoute, signal, requireCurrent: () => true };
  assert.equal(await revoke(revokeInput), false);
  assert.deepEqual(revocations, []);
  const close = applyFriendshipEvent({ localProfileId: own.profileId, peerProfileId, previous: installed.pair,
    nowMs: clock(), maximumRequests: 1, event: { kind: 'remove', actorProfileId: own.profileId, expectedRevision: installed.pair.revision } });
  assert.equal(await pair.compareAndSetPair(own.profileId, peerProfileId, installed, { ...installed, pair: close.nextState }), true);
  assert.equal(await revoke(revokeInput), false, 'a lost reply retains the exact retired record');
  assert.equal((await storage.transaction(tx => listRetiredTemporarySiblingRoutesFromTransaction(tx, retiredScope()))).length, 1);
  assert.equal(await revoke(revokeInput), true);
  assert.match(revocations[0], /^[a-f0-9]{64}$/);
  assert.deepEqual(revocations, [revocations[0], revocations[0]]);
  assert.deepEqual(await storage.transaction(tx => listRetiredTemporarySiblingRoutesFromTransaction(tx, retiredScope())), []);
});

test('temporary sibling initiator proves the original episode and new sibling, then installs only its pinned bilateral route', async t => {
  const at = 1_800_000_000_000;
  const [ownRoster] = signedRefreshRosters(1);
  const local = { root: ownRoster.proof.root, profileId: friendsProfileIdForRoot(ownRoster.proof.root),
    privateKey: ownRoster.rootPrivateKey, deviceId: ownRoster.proof.approval.writerDevice };
  const extra = generateKeyPairSync('ed25519');
  const deviceKey = extra.publicKey.export({ format: 'jwk' }).x;
  const siblingDeviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const [roster] = signedRefreshRosters(1, [{ deviceId: siblingDeviceId, deviceKey }]);
  const peerRoot = roster.proof.root;
  const peerProfileId = friendsProfileIdForRoot(peerRoot);
  const anchorPeerDeviceId = roster.proof.approval.writerDevice;
  const localRosterHead = ownRoster.head;
  const storage = resolutionStorage(t, local.profileId);
  const pairScope = { localProfileId: local.profileId, peerProfileId, policy: 'codes-only', maximumRequests: 2 };
  const prepared = preparePrivateFriendRequest({ requestId: hexId('c'), senderProfileId: local.profileId, senderRoot: local.root,
    recipientProfileId: peerProfileId, issuedAtMs: at - 100, expiresAtMs: at + 200 });
  const proof = { ...prepared.proof, signature: sign(null, prepared.frame, local.privateKey).toString('base64url') };
  const { request } = await verifyPrivateFriendRequest({ proof, expectedSenderProfileId: local.profileId,
    expectedRecipientProfileId: peerProfileId, pinnedSenderRoot: local.root, nowMs: at - 50 });
  const verifiedRequest = { ...request, expiresAtMs: proof.expiresAtMs };
  const pending = applyFriendshipEvent({ ...pairScope, previous: null, nowMs: at - 50,
    event: { kind: 'request', actorProfileId: local.profileId, request: verifiedRequest, proofKind: 'targeted-friend-code' } }).nextState;
  const signed = preparePrivateFriendResolution({ request: verifiedRequest, kind: 'accept', actorProfileId: peerProfileId,
    actorRoot: peerRoot, issuedAtMs: at - 10 });
  const acceptance = { ...signed.proof, signature: sign(null, signed.frame, roster.rootPrivateKey).toString('base64url') };
  const accepted = applyFriendshipEvent({ ...pairScope, previous: pending, nowMs: at, event: acceptance }).nextState;
  const episodeId = acceptedFriendsEpisode(accepted, local.profileId, peerProfileId);
  const pairs = new FriendsPairStore({ storage, localProfileId: local.profileId });
  await storage.transaction(async tx => {
    const pendingRow = { peerRoot, peerTrust: 'tofu', pair: pending };
    const acceptedRow = { ...pendingRow, pair: accepted };
    assert.ok(await pairs.compareAndSetPairFromTransaction(tx, local.profileId, peerProfileId, null, pendingRow));
    assert.ok(await saveFriendsRelationshipRequestFromTransaction(tx, { ...pairScope, pair: pending, proof, nowMs: at - 50 }));
    assert.ok(await pairs.compareAndSetPairFromTransaction(tx, local.profileId, peerProfileId, pendingRow, acceptedRow));
    assert.ok(await saveFriendsRelationshipAcceptanceFromTransaction(tx, { ...pairScope, pair: accepted, proof: acceptance, nowMs: at }));
  });
  const room = { serverId: '4'.repeat(32), authorityId: hexId('e'), relayId: hexId('1'), generationId: hexId('2') };
  const expectedAttempt = temporarySiblingAttemptId(episodeId, room, { profileId: local.profileId, deviceId: local.deviceId, rosterHead: localRosterHead },
    { profileId: peerProfileId, deviceId: anchorPeerDeviceId, rosterHead: roster.head }, siblingDeviceId);
  const anchorDigest = hexId('6');
  const offer = { state: 'ready', digest: hexId('7'), peerProfileId, peerDeviceId: siblingDeviceId,
    challengeExpiresAtMs: at + 300, routeExpiresAtMs: at + 3000 };
  const signalPublicKey = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 12)]).toString('base64url');
  const signalProof = signFriendsSignalIdentityProof({ profileId: peerProfileId, deviceId: siblingDeviceId, rosterHead: roster.head,
    signalPublicKey, devicePrivateKey: extra.privateKey });
  const localSignalPublicKey = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 13)]).toString('base64url');
  const localSignal = signFriendsSignalIdentityProof({ profileId: local.profileId, deviceId: local.deviceId, rosterHead: localRosterHead,
    signalPublicKey: localSignalPublicKey, devicePrivateKey: ownRoster.devicePrivateKey });
  let published;
  let rosterReplaced = true;
  let active = true;
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op === 'publishIdentity') {
      assert.deepEqual(input, { op: 'publishIdentity', rosterHead: localRosterHead, signalPublicKey: localSignalPublicKey,
        signature: localSignal.signature });
      published = input;
      reply(response, 200, { ok: true });
    } else if (input.op === 'requestSiblingConsent') {
      assert.ok(published, 'retained device must publish identity before creating the offer');
      assert.deepEqual(input, { op: input.op, anchorDigest, attemptId: expectedAttempt, siblingDeviceId, replaceDigest: '' });
      reply(response, 200, offer);
    } else if (input.op === 'lookupDirectConsent') {
      assert.equal(input.digest, offer.digest);
      reply(response, 200, active ? { active, sendRevision: 10, receiveRevision: 9, expiresAtMs: offer.routeExpiresAtMs } : { active });
    } else {
      assert.equal(input.op, 'getConsentSignalIdentity');
      assert.equal(input.digest, offer.digest);
      reply(response, 200, { proof: signalProof });
    }
    return true;
  }, undefined, { profileId: local.profileId, deviceId: local.deviceId, rosterHead: localRosterHead, relayStorageHeader: 'volatile',
    temporarySiblingRosterHeader: '1' }, true, false, undefined, undefined, undefined, undefined, '1', '1', undefined, '1', '1');
  const route = { origin: relay.origin, tlsFingerprint: relay.expected.fingerprint, relayId: room.relayId, generationId: room.generationId };
  const signal = AbortSignal.timeout(6000);
  const rosterHeads = { localRosterHead, peerRosterHead: roster.head };
  const native = createNativeTemporarySiblingConsent({ identity: { get: async () => ({ ...local, profileKey: local.root }) },
    devices: { async issueSignalIdentityProof({ profileId, deviceId, rosterProof, storage: actualStorage }) {
      assert.equal(profileId, local.profileId);
      assert.equal(deviceId, local.deviceId);
      assert.equal(rosterProof, ownRoster.proof);
      assert.equal(actualStorage, storage);
      return rosterReplaced ? { ...localSignal, rosterHead: hexId('e') } : localSignal;
    } }, rosters: { async readStoredProof({ pinnedRoot }) {
      assert.ok(pinnedRoot === local.root || pinnedRoot === peerRoot);
      return pinnedRoot === local.root ? ownRoster.proof : roster.proof;
    } }, clock: () => at,
    api: { PublicKey: { deserialize: bytes => ({ serialize: () => Buffer.from(bytes) }) } }, temporaryDirect: {
      async acquireRoute({ peerDeviceId, requireCurrent }) {
        assert.equal(peerDeviceId, anchorPeerDeviceId);
        const mailbox = await relay.open();
        return { mailbox, route, signal, requireCurrent, withCurrent: work => work(requireCurrent), release: mailbox.close,
          temporaryRoom: room, context: { localDeviceId: local.deviceId, pairRevision: accepted.revision }, rosterHeads,
          routeBinding: { digest: anchorDigest } };
      },
    } });
  const input = { storage, signal, ...pairScope, peerRoot, anchorPeerDeviceId, siblingDeviceId, temporaryRoom: room, requireCurrent: () => true };
  assert.equal(await native.request({ ...input, siblingDeviceId: hexId('f') }), null);
  assert.equal(await native.request(input), null, 'signed local proof for a replaced roster must not reach the Relay');
  assert.equal(published, undefined);
  assert.equal(relay.seen.some(event => event.op === 'requestSiblingConsent'), false);
  rosterReplaced = false;
  const candidate = await native.request(input);
  const verified = readNativeTemporarySiblingConsent(candidate);
  assert.equal(verified?.pin, signalPublicKey);
  assert.equal(verified?.siblingRole, 'initiator');
  assert.equal(verified?.episodeId, episodeId);
  assert.deepEqual(await installVerifiedTemporarySiblingRelationship({ storage, candidate, localRoot: local.root,
    signal, requireCurrent: () => true, clock: () => at }), { status: 'installed' });
  active = false;
  assert.equal(await candidate.revalidate(), false);
  candidate.release();
});

async function acceptedConsentWorkerFixture(t, onOperation, direction = 'outgoing') {
  const local = resolutionProfile(hexId('4'));
  const peer = resolutionProfile(hexId('7'));
  const localProfileId = local.profileId;
  const nowMs = 1_800_000_000_000;
  const expiresAtMs = nowMs + 60_000;
  const consentDigest = hexId('a');
  const relay = await fixture(t, onOperation, undefined, { profileId: localProfileId, deviceId: local.deviceId },
    true, false, undefined, undefined, undefined, undefined, '1', '1');
  const route = { relayId: relay.expected.relayId, generationId: relay.expected.generationId,
    origin: 'https://relay.pawtalk.net', tlsFingerprint: relay.expected.fingerprint };
  const open = origin => relay.open({ origin: origin ?? route.origin });
  const mailbox = await open();
  const persisted = new Map();
  const storage = resolutionStorage(t, localProfileId, false, persisted);
  const pairStore = new FriendsPairStore({ storage, localProfileId });
  const [requester, accepter] = direction === 'incoming' ? [peer, local] : [local, peer];
  const request = { recipientProfileId: accepter.profileId, senderProfileId: requester.profileId, requestId: hexId('b'),
    requestDigest: hexId('c'), issuedAtMs: nowMs - 1000, expiresAtMs, status: 'pending' };
  const prepared = preparePrivateFriendResolution({ request, kind: 'accept', actorProfileId: accepter.profileId,
    actorRoot: accepter.root, issuedAtMs: nowMs });
  const proof = { ...prepared.proof, signature: sign(null, prepared.frame, accepter.privateKey).toString('base64url') };
  const locator = { direction, localProfileId, peerProfileId: peer.profileId, localDeviceId: local.deviceId,
    peerDeviceId: peer.deviceId, requestId: request.requestId, requestDigest: request.requestDigest, expiresAtMs,
    peerRoot: peer.root, peerSignalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 24)]).toString('base64url'), route };
  const pair = { localProfileId, peerProfileId: peer.profileId, blocked: false, closedThroughMs: 0, revision: 2,
    changedAtMs: nowMs, friendSinceMs: nowMs, requests: [{ ...request, status: 'accepted' }] };
  const selections = new FriendsRelaySelections({ storage, localProfileId });
  assert.equal((await selections.select({ localDeviceId: local.deviceId, peerProfileId: peer.profileId, route,
    expectedRevision: 0, requireCurrent: () => true })).status, 'selected');
  await storage.transaction(async tx => {
    assert.ok(await saveFirstContactReturnFromTransaction(tx, locator));
    const previous = { peerRoot: peer.root, peerTrust: 'tofu',
      pair: { ...pair, revision: 1, changedAtMs: request.issuedAtMs, friendSinceMs: null, requests: [request] } };
    assert.ok(await pairStore.compareAndSetPairFromTransaction(tx, localProfileId, peer.profileId, null, previous));
    assert.ok(await pairStore.compareAndSetPairFromTransaction(tx, localProfileId, peer.profileId, previous, { ...previous, pair }));
    const storedLocator = await readFirstContactReturnFromTransaction(tx, locator, nowMs);
    await stageAcceptedConsentFromTransaction(tx, { selectedRoute: route, requireSelectedConsentRoute: true,
      locator: storedLocator, proof, pair, nowMs, expiresAtMs });
  });
  const controller = new AbortController();
  const requireCurrent = () => !controller.signal.aborted;
  const authorized = ({ context, binding }) => {
    assert.equal(context.localProfileId, localProfileId);
    assert.equal(context.peerProfileId, peer.profileId);
    assert.equal(context.localDeviceId, local.deviceId);
    assert.equal(context.peerDeviceId, peer.deviceId);
    assert.deepEqual(context.route, route);
    const { localProfileId: owner, ...job } = context;
    const independentlyBound = acceptedConsentBinding(owner, job);
    assert.equal(independentlyBound, binding);
    return { mailbox, digest: consentDigest, binding, expiresAtMs, requireCurrent, withCurrent: handoff => handoff() };
  };
  const process = overrides => processPendingAcceptedConsents({ storage, localProfileId, signal: controller.signal,
    requireCurrent, authorize: authorized, now: () => nowMs, ...overrides });
  const issue = overrides => issueAcceptedConsentOffer({ storage, localProfileId, peerProfileId: peer.profileId, signal: controller.signal,
    requireCurrent, authorize: authorized, now: () => nowMs, ...overrides });
  const removeFriend = () => storage.transaction(async tx => {
    const previous = await pairStore.readPairFromTransaction(tx, localProfileId, peer.profileId);
    const { nextState } = applyFriendshipEvent({ ...pair, previous: previous.pair,
      event: { kind: 'remove', actorProfileId: localProfileId, expectedRevision: 2 }, nowMs, maximumRequests: 8 });
    assert.ok(await pairStore.compareAndSetPairFromTransaction(tx, localProfileId, peer.profileId, previous, { ...previous, pair: nextState }));
  });
  return { relay, mailbox, open, storage, pairStore, persisted, localProfileId, consentDigest, controller, process, authorized, removeFriend, nowMs, issue, peer,
    reopen: async () => { await storage.close(); return resolutionStorage(t, localProfileId, false, persisted); },
    requesterId: requester.profileId, requestId: request.requestId };
}

test('accepted direct consent captures the exact predecessor in both requester roles without preparing delivery', async t => {
  for (const direction of ['incoming', 'outgoing']) {
    await t.test(direction, async subtest => {
      const f = await acceptedConsentWorkerFixture(subtest, (input, response, reply) => {
        if (input.op === 'confirmDirectConsent') reply(response, 200, { committed: true });
        else if (input.op === 'lookupDirectConsent') reply(response, 200,
          { active: true, sendRevision: 3, receiveRevision: 4, expiresAtMs: f.nowMs + 30_000 });
        else assert.fail('Unexpected Relay operation');
        return true;
      }, direction);
      const authority = { grantId: 'admission-42', grantRevision: 6,
        localRosterHead: hexId('5'), peerRosterHead: hexId('8') };
      const before = new Map(f.persisted);
      const result = await f.process({ trackRevocations: true, enableReauthPredecessorCapture: true, authorize(scope) {
        return { ...f.authorized(scope), routeExpiresAtMs: f.nowMs + 40_000, authority };
      } });
      assert.equal(result.activeSnapshots.length, 1);
      const observed = await f.storage.transaction(async tx => {
        const predecessor = await readFriendsReauthPredecessorFromTransaction(tx,
          { localProfileId: f.localProfileId, digest: f.consentDigest, nowMs: f.nowMs + 1 });
        const route = await readFriendsDirectRouteFromTransaction(tx,
          { localProfileId: f.localProfileId, digest: f.consentDigest, nowMs: f.nowMs + 1 });
        return { predecessor, route, pair: (await f.pairStore.readPairFromTransaction(tx, f.localProfileId, f.peer.profileId)).pair,
          outbox: await tx.getState('friends-direct-outbox', f.localProfileId),
          sessions: await tx.getState('dm-signal-sessions', f.localProfileId) };
      });
      assert.equal(observed.predecessor.state, 'captured');
      assert.equal(observed.predecessor.episodeId,
        acceptedFriendsEpisode(observed.pair, f.localProfileId, f.peer.profileId));
      assert.equal(observed.predecessor.entry.active.sendRevision, 3);
      assert.equal(observed.predecessor.entry.active.receiveRevision, 4);
      assert.equal(observed.route.digest, f.consentDigest);
      assert.equal(observed.outbox, null);
      assert.equal(observed.sessions, null);
      const changedKeys = [...f.persisted].filter(([key, value]) => !before.get(key)?.equals(value)).map(([key]) => key).sort();
      assert.deepEqual(changedKeys, [
        `state.friends-consent-revocations.${f.localProfileId}`,
        `state.friends-reauth-predecessors.${f.localProfileId}`,
      ]);
      const reopened = await f.reopen();
      const persisted = await reopened.transaction(tx => readFriendsReauthPredecessorFromTransaction(tx,
        { localProfileId: f.localProfileId, digest: f.consentDigest, nowMs: f.nowMs + 60_000 }));
      assert.equal(persisted.entry.digest, f.consentDigest);
      assert.equal(persisted.entry.active.sendRevision, 3);
      assert.deepEqual(f.relay.seen.slice(2).map(item => item.op), ['confirmDirectConsent', 'lookupDirectConsent']);
    });
  }
});

test('accepted direct consent rolls back the active observation and predecessor together before commit', async t => {
  const f = await acceptedConsentWorkerFixture(t, (input, response, reply) => {
    if (input.op === 'confirmDirectConsent') reply(response, 200, { committed: true });
    else if (input.op === 'lookupDirectConsent') reply(response, 200,
      { active: true, sendRevision: 3, receiveRevision: 4, expiresAtMs: f.nowMs + 30_000 });
    else assert.fail('Unexpected Relay operation');
    return true;
  });
  const authority = { grantId: 'admission-42', grantRevision: 6,
    localRosterHead: hexId('5'), peerRosterHead: hexId('8') };
  const authorize = scope => ({ ...f.authorized(scope), routeExpiresAtMs: f.nowMs + 40_000, authority });
  const storage = { transaction(work, beforeCommit) {
    return f.storage.transaction(async tx => {
      const result = await work(tx);
      if (await tx.getState('friends-reauth-predecessors', f.localProfileId)) throw new Error('injected writer crash');
      return result;
    }, beforeCommit);
  } };
  await assert.rejects(f.process({ storage, trackRevocations: true, enableReauthPredecessorCapture: true, authorize }), /injected writer crash/);
  assert.equal(await f.storage.transaction(tx => readFriendsReauthPredecessorFromTransaction(tx,
    { localProfileId: f.localProfileId, digest: f.consentDigest, nowMs: f.nowMs + 1 })), null);
  assert.equal(await f.storage.transaction(tx => readFriendsDirectRouteFromTransaction(tx,
    { localProfileId: f.localProfileId, digest: f.consentDigest, nowMs: f.nowMs + 1 })).active, undefined);
  const restarted = await f.reopen();
  const result = await processPendingAcceptedConsents({ storage: restarted, localProfileId: f.localProfileId,
    signal: f.controller.signal, requireCurrent: () => !f.controller.signal.aborted, authorize,
    trackRevocations: true, enableReauthPredecessorCapture: true, now: () => f.nowMs });
  assert.equal(result.activeSnapshots.length, 1);
  assert.equal((await restarted.transaction(tx => readFriendsReauthPredecessorFromTransaction(tx,
    { localProfileId: f.localProfileId, digest: f.consentDigest, nowMs: f.nowMs + 1 }))).state, 'captured');
});

test('ordinary accepted activation never reads the disabled predecessor store', async t => {
  const f = await acceptedConsentWorkerFixture(t, (input, response, reply) => {
    if (input.op === 'confirmDirectConsent') reply(response, 200, { committed: true });
    else if (input.op === 'lookupDirectConsent') reply(response, 200,
      { active: true, sendRevision: 3, receiveRevision: 4, expiresAtMs: f.nowMs + 30_000 });
    else assert.fail('Unexpected Relay operation');
    return true;
  });
  const corrupt = Buffer.from('{"version":999,"entries":[]}');
  await f.storage.transaction(tx => tx.putState('friends-reauth-predecessors', f.localProfileId, corrupt));
  const authority = { grantId: 'admission-42', grantRevision: 6,
    localRosterHead: hexId('5'), peerRosterHead: hexId('8') };
  const result = await f.process({ trackRevocations: true, authorize(scope) {
    return { ...f.authorized(scope), routeExpiresAtMs: f.nowMs + 40_000, authority };
  } });
  assert.equal(result.activeSnapshots.length, 1);
  assert.equal((await f.storage.transaction(tx => tx.getState('friends-reauth-predecessors', f.localProfileId))).equals(corrupt), true);
  assert.equal((await f.storage.transaction(tx => readFriendsDirectRouteFromTransaction(tx,
    { localProfileId: f.localProfileId, digest: f.consentDigest, nowMs: f.nowMs + 1 }))).active.sendRevision, 3);
});

test('accepted consent offer follows the original requester in both directions without holding the writer', async t => {
  for (const direction of ['incoming', 'outgoing']) {
    await t.test(direction, async subtest => {
      const f = await acceptedConsentWorkerFixture(subtest, async (input, response, reply) => {
        assert.deepEqual(input, { op: 'issueDirectConsent', requesterId: f.requesterId, requestId: f.requestId });
        await f.storage.transaction(tx => tx.putState('consent-test', 'writer-available', Buffer.of(1)));
        reply(response, 200, { digest: f.consentDigest, peerProfileId: f.peer.profileId, peerDeviceId: f.peer.deviceId,
          challengeExpiresAtMs: f.nowMs - 1 });
        return true;
      }, direction);
      assert.equal(await f.issue({ authorize: undefined }), null);
      assert.deepEqual(f.relay.seen.map(({ op }) => op), ['begin', 'finish']);
      let expectedBinding;
      const result = await f.issue({ authorize(scope) {
        assert.equal(scope.operation, 'issue');
        assert.equal(scope.context.direction, direction);
        expectedBinding = scope.binding;
        return { ...f.authorized(scope), expiresAtMs: f.nowMs + 500 };
      } });
      assert.deepEqual(result, { digest: f.consentDigest, binding: expectedBinding, expiresAtMs: f.nowMs + 500 });
    });
  }
});

test('foreground consent obtains the durable offer before confirmation and active route lookup', { timeout: 8000 }, async t => {
  const observed = Promise.withResolvers();
  const commands = [];
  const f = await acceptedConsentWorkerFixture(t, (input, response, reply) => {
    if (input.op === 'issueDirectConsent') {
      assert.deepEqual(input, { op: 'issueDirectConsent', requesterId: f.requesterId, requestId: f.requestId });
      reply(response, 200, { digest: f.consentDigest, peerProfileId: f.peer.profileId, peerDeviceId: f.peer.deviceId,
        challengeExpiresAtMs: f.nowMs + 1000 });
    } else if (input.op === 'confirmDirectConsent') {
      assert.equal(input.digest, f.consentDigest);
      reply(response, 200, { committed: true });
    } else {
      assert.deepEqual(input, { op: 'lookupDirectConsent', digest: f.consentDigest });
      reply(response, 200, { active: true, sendRevision: 1, receiveRevision: 1, expiresAtMs: f.nowMs + 4000 });
    }
    return true;
  });
  const service = createFriendsHistoryService({ readIdentity: async () => ({ profileId: f.relay.expected.profileId }),
    openStore: async () => f.storage, mayRead: () => true, now: () => f.nowMs,
    messaging: { acceptedConsent: {
      authorize(input) {
        commands.push(input.operation);
        if (input.operation === 'lookup') assert.equal(input.expectedDigest, f.consentDigest);
        const { digest: _issuedByRelay, ...scope } = f.authorized(input);
        return scope;
      },
      onActiveSnapshot({ snapshot }) { observed.resolve(snapshot); },
    } },
  });
  try {
    await service.resumeOutbox();
    const snapshot = await observed.promise;
    assert.equal(snapshot.status, 'active-snapshot');
    assert.equal(snapshot.sendRevision, 1);
    assert.equal(snapshot.receiveRevision, 1);
    assert.deepEqual(commands, ['confirm', 'issue', 'lookup']);
    assert.deepEqual(f.relay.seen.map(message => message.op).slice(2),
      ['issueDirectConsent', 'confirmDirectConsent', 'lookupDirectConsent']);
  } finally {
    await service.close();
  }
});

test('native consent provider opens TLS only for the exact selected Relay revision and live admission', async t => {
  const at = 1_800_000_000_001;
  function participant() {
    const root = generateKeyPairSync('ed25519');
    const device = generateKeyPairSync('ed25519');
    const rootKey = root.publicKey.export({ format: 'jwk' }).x;
    const deviceKey = device.publicKey.export({ format: 'jwk' }).x;
    const profileId = friendsProfileIdForRoot(rootKey);
    const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
    const approval = { writerDevice: deviceId, writerKey: deviceKey, afterRevision: 0, afterDigest: null,
      formerAuthority: null, validUntilMs: at + 60_000 };
    const authorization = friendsRosterWriterFrame(rootKey, approval);
    approval.signature = sign(null, authorization, root.privateKey).toString('base64url');
    const authorityId = createHash('sha256').update(authorization).update(Buffer.from(approval.signature, 'base64url')).digest('hex');
    const record = { revision: 1, predecessor: null, expiresAtMs: at + 30_000, devices: [{ deviceId, deviceKey }] };
    const roster = friendsRosterRecordFrame(rootKey, authorityId, record);
    record.signature = sign(null, roster, device.privateKey).toString('base64url');
    const rosterHead = createHash('sha256').update(roster).update(Buffer.from(record.signature, 'base64url')).digest('hex');
    return { profileId, deviceId, device, root, rosterHead, proof: { version: 2, root: rootKey, approval, record } };
  }
  const local = participant();
  const peer = participant();
  const otherPeer = participant();
  const fixtureKeys = new Map([
    ['pawtalk:friends:root:v1', local.root.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64url')],
    [`pawtalk:friends:device:v1:${local.profileId}`, JSON.stringify({ version: 1, profileId: local.profileId,
      privateKey: local.device.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64url') })],
  ]);
  const archiveEvents = [];
  const credentials = { async load(slot) { return fixtureKeys.get(slot) ?? null; }, async save(slot, value) {
    archiveEvents.push('persist'); fixtureKeys.set(slot, value);
  } };
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  for (const participant of [local, peer, otherPeer]) {
    assert.equal((await rosters.observe({ localProfileId: local.profileId, pinnedRoot: participant.proof.root,
      proof: participant.proof, nowMs: at })).decision, 'accepted');
  }
  const storage = resolutionStorage(t, local.profileId);
  const pairStore = new FriendsPairStore({ storage, localProfileId: local.profileId });
  const friendSinceMs = at - 100;
  const request = { requestId: hexId('a'), requestDigest: hexId('b'), senderProfileId: local.profileId,
    recipientProfileId: peer.profileId, issuedAtMs: friendSinceMs - 1, expiresAtMs: at + 30_000, status: 'accepted' };
  await storage.transaction(tx => pairStore.compareAndSetPairFromTransaction(tx, local.profileId, peer.profileId, null, {
    peerRoot: peer.proof.root, peerTrust: 'tofu', pair: { localProfileId: local.profileId, peerProfileId: peer.profileId,
      blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: friendSinceMs, friendSinceMs, requests: [request] },
  }));
  await storage.transaction(tx => pairStore.compareAndSetPairFromTransaction(tx, local.profileId, otherPeer.profileId, null, {
    peerRoot: otherPeer.proof.root, peerTrust: 'tofu', pair: { localProfileId: local.profileId, peerProfileId: otherPeer.profileId,
      blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: friendSinceMs, friendSinceMs,
      requests: [{ ...request, requestId: hexId('c'), requestDigest: hexId('d'), recipientProfileId: otherPeer.profileId }] },
  }));
  const peerApproval = friendsRosterWriterFrame(peer.proof.root, peer.proof.approval);
  const peerAuthority = createHash('sha256').update(peerApproval)
    .update(Buffer.from(peer.proof.approval.signature, 'base64url')).digest('hex');
  const nextRecord = { ...peer.proof.record, revision: 2, predecessor: peer.rosterHead };
  const nextFrame = friendsRosterRecordFrame(peer.proof.root, peerAuthority, nextRecord);
  nextRecord.signature = sign(null, nextFrame, peer.device.privateKey).toString('base64url');
  const nextHead = createHash('sha256').update(nextFrame).update(Buffer.from(nextRecord.signature, 'base64url')).digest('hex');
  const roster = rosterPublicationWire({ ...peer.proof, record: nextRecord });
  const chain = [rosterPublicationWire(peer.proof)];
  let corruptRoster = true;
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op === 'getDirectConsentRefreshRoster') {
      assert.deepEqual(input, { op: 'getDirectConsentRefreshRoster', digest, knownRevision: 1, knownHead: peer.rosterHead });
      const wire = corruptRoster ? { ...roster, record: { ...roster.record, signature: peer.proof.record.signature } } : roster;
      reply(response, 200, { roster: wire, chain });
      return true;
    }
    assert.deepEqual(input, { op: 'lookupDirectConsent', digest });
    reply(response, 200, { active: false });
    return true;
  }, undefined, { profileId: local.profileId, deviceId: local.deviceId, rosterHead: local.rosterHead,
    directConsentRefreshHeader: '1', directConsentRefreshRosterHeader: '1' },
  true, false, undefined, undefined, undefined, undefined, '1', '1', (input, socket, challenge) => {
    const binding = socket.exportKeyingMaterial(32, 'EXPORTER-PawTalk-Relay-Session-v1').toString('hex');
    const bytes = signatureFrame('pawtalk-relay-device-session-prototype-v1', challenge.relayId, challenge.generationId,
      challenge.runtimeId, challenge.profileId, challenge.deviceId, challenge.rosterHead, String(challenge.scopes),
      challenge.nonce, String(challenge.issuedMs), String(challenge.expiresMs), binding);
    assert.equal(input.nonce, challenge.nonce);
    assert.equal(verify(null, bytes, local.device.publicKey, Buffer.from(input.signature, 'base64url')), true);
  });
  const route = { origin: 'https://relay.pawtalk.net', relayId: relay.expected.relayId, generationId: relay.expected.generationId,
    tlsFingerprint: relay.expected.fingerprint };
  const dial = relay.options({ origin: route.origin }).openTLS;
  let failNextDial = false;
  const provider = createFriendsNativeConsentProvider({ credentials, friendsIdentity: new FriendsIdentity(credentials),
    lifecycleArchive: {
      archiveLifecycleRosterChainFromTransaction(_tx, input) {
        assert.deepEqual(input.scope, { profileId: local.profileId, peerId: peer.profileId,
          episodeId: acceptedFriendsEpisode({ localProfileId: local.profileId, peerProfileId: peer.profileId,
            blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: friendSinceMs,
            friendSinceMs, requests: [request] }, local.profileId, peer.profileId) });
        assert.deepEqual(input.proofs, [rosterPublicationWire(peer.proof), roster]);
        assert.deepEqual(input.retirementsByHead, {});
        assert.equal(input.requireCurrent(), true);
        archiveEvents.push('archive');
        return 'archived';
      },
      confirmLifecycleRosterArchiveFromTransaction(_tx, input) {
        assert.equal(input.currentRosterHead, nextHead);
        assert.equal(input.requireCurrent(), true);
        archiveEvents.push('confirm');
        return true;
      },
    },
    now: () => at, openTLS(...args) {
      if (failNextDial) {
        failNextDial = false;
        throw new Error('test dial failed');
      }
      return dial(...args);
    } });
  const controller = new AbortController();
  t.after(() => controller.abort());
  const requireCurrent = () => !controller.signal.aborted;
  const input = { context: { localProfileId: local.profileId, localDeviceId: local.deviceId, peerProfileId: peer.profileId,
    peerDeviceId: peer.deviceId, pairRevision: 1, selectionRevision: 1, friendSinceMs, expiresAtMs: at + 60_000, route },
  binding: hexId('6'), storage, signal: controller.signal, requireCurrent };
  assert.equal(await provider.authorize(input), null);
  assert.equal(relay.counts().connects, 0);
  const store = new FriendsRelaySelections({ storage, localProfileId: local.profileId });
  const selection = { localDeviceId: local.deviceId, peerProfileId: peer.profileId };
  await store.select({ ...selection, route, expectedRevision: 0, requireCurrent });
  await store.select({ ...selection, peerProfileId: otherPeer.profileId, route, expectedRevision: 0, requireCurrent });
  assert.equal(await provider.authorize(input), null, 'a selected Relay still requires an authenticated local admission');
  const admissions = new FriendsRelayAdmissions({ storage, profileId: local.profileId, clock: () => at });
  const grant = { origin: route.origin, relayId: route.relayId, generationId: route.generationId, fingerprint: route.tlsFingerprint,
    grantId: hexId('8'), profileId: local.profileId, deviceId: local.deviceId, expiresAtMs: at + 25_000 };
  assert.equal((await admissions.save({ result: grant, expectedRevision: 0, requireCurrent })).status, 'saved');
  const { selectionRevision: _ignored, ...legacy } = input.context;
  assert.equal(await provider.authorize({ ...input, context: legacy }), null);
  assert.equal(await provider.authorize({ ...input, context: { ...input.context, selectionRevision: 2 } }), null);
  const expectedAuthority = { grantId: grant.grantId, grantRevision: 1, localRosterHead: local.rosterHead, peerRosterHead: peer.rosterHead };
  assert.equal(await provider.authorize({ ...input, localOnly: true }), null);
  for (const change of [{ grantId: hexId('9') }, { grantRevision: 2 }, { localRosterHead: hexId('a') },
    { peerRosterHead: hexId('a') }, { extra: true }]) {
    assert.equal(await provider.authorize({ ...input, expectedAuthority: { ...expectedAuthority, ...change } }), null);
  }
  const offline = await provider.authorize({ ...input, expectedAuthority, localOnly: true });
  assert.deepEqual(offline.authority, expectedAuthority);
  assert.equal(offline.mailbox, undefined);
  assert.equal(await offline.withCurrent(() => true), true);
  assert.equal(relay.counts().connects, 0);
  const other = { ...input, binding: hexId('7'), context: { ...input.context,
    peerProfileId: otherPeer.profileId, peerDeviceId: otherPeer.deviceId },
    expectedAuthority: { ...expectedAuthority, peerRosterHead: otherPeer.rosterHead } };
  const [lease, otherLease] = await Promise.all([provider.authorize({ ...input, expectedAuthority }), provider.authorize(other)]);
  assert.equal(relay.counts().connects, 1, 'concurrent authorized peers must share one TLS handshake in the same pool');
  assert.equal(otherLease.mailbox, lease.mailbox);
  assert.deepEqual(otherLease.authority, other.expectedAuthority);
  assert.equal(otherLease.binding, other.binding);
  assert.deepEqual(lease.authority, expectedAuthority);
  assert.equal(lease.expiresAtMs, at + 25_000);
  assert.equal((await provider.authorize(input)).mailbox, lease.mailbox);
  assert.deepEqual(await lease.mailbox.lookupDirectConsent({ digest }, { withSend: lease.withCurrent }), { active: false });
  const discovery = await provider.authorizeRosterDiscovery({ ...input, previousAuthority: expectedAuthority });
  assert.ok(discovery.mailbox.supportsDirectConsentRefreshRoster);
  const args = { digest, knownRevision: discovery.rosterDiscovery.knownRevision, knownHead: discovery.rosterDiscovery.knownHead };
  const corrupt = await discovery.mailbox.getDirectConsentRefreshRoster(args, { withSend: discovery.withCurrent });
  assert.equal(await discovery.rosterDiscovery.observe(corrupt.roster, corrupt.chain, () => true), false);
  assert.equal((await rosters.readCheckpoint({ localProfileId: local.profileId, pinnedRoot: peer.proof.root })).head.digest, peer.rosterHead);
  corruptRoster = false;
  const signed = await discovery.mailbox.getDirectConsentRefreshRoster(args, { withSend: discovery.withCurrent });
  assert.equal(await discovery.rosterDiscovery.observe(signed.roster, signed.chain, () => false), false);
  assert.equal((await rosters.readCheckpoint({ localProfileId: local.profileId, pinnedRoot: peer.proof.root })).head.digest, peer.rosterHead);
  archiveEvents.length = 0;
  assert.equal(await discovery.rosterDiscovery.observe(signed.roster, signed.chain, () => true), true);
  assert.deepEqual(archiveEvents, ['archive', 'persist', 'confirm'],
    'the protected archive must precede CredentialStore persistence and confirmation');
  const refresh = await provider.authorizeRefresh({ ...input, previousAuthority: expectedAuthority });
  assert.equal(refresh.authority.peerRosterHead, nextHead);
  assert.equal(await discovery.withCurrent(() => assert.fail('old peer proof reached a handoff')), null);

  assert.equal((await admissions.retire({ result: grant, expectedRevision: 1, requireCurrent })).status, 'retired');
  assert.equal(await lease.withCurrent(() => assert.fail('retired admission reached handoff')), null);
  assert.equal(await offline.withCurrent(() => assert.fail('retired admission reached local staging')), null);
  assert.equal(await provider.authorize({ ...input, expectedAuthority, localOnly: true }), null);
  assert.equal(await provider.authorize(input), null);
  assert.equal((await admissions.save({ result: { ...grant, grantId: hexId('9') }, expectedRevision: 2, requireCurrent })).status, 'saved');
  const renewed = await provider.authorize(input);
  assert.notEqual(renewed.mailbox, lease.mailbox, 'a replacement grant must authenticate a new mailbox');
  assert.equal((await store.revoke({ ...selection, expectedRevision: 1, requireCurrent })).status, 'revoked');
  assert.equal((await store.select({ ...selection, route, expectedRevision: 2, requireCurrent })).status, 'selected');
  assert.equal(await renewed.withCurrent(() => assert.fail('reselecting the same route revived a stale handoff')), null);
  assert.equal(await provider.authorize(input), null);
  assert.equal((await provider.authorize({ ...input, context: { ...input.context, selectionRevision: 3 } })).mailbox, renewed.mailbox);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish', 'lookupDirectConsent', 'getDirectConsentRefreshRoster', 'getDirectConsentRefreshRoster', 'begin', 'finish']);

  const retryController = new AbortController();
  t.after(() => retryController.abort());
  const retryPrimary = { ...input, context: { ...input.context, selectionRevision: 3 }, signal: retryController.signal };
  const retryOther = { ...other, expectedAuthority: undefined, signal: retryController.signal };
  const connects = relay.counts().connects;
  failNextDial = true;
  const retried = await Promise.allSettled([provider.authorize(retryPrimary), provider.authorize(retryOther)]);
  assert.deepEqual(retried.map(result => result.status).sort(), ['fulfilled', 'rejected']);
  const recovered = retried.find(result => result.status === 'fulfilled').value;
  assert.ok(recovered?.mailbox, 'an authorized waiter can open a fresh connection after the first dial fails');
  assert.equal(relay.counts().connects, connects + 1);
  const retriedOther = await provider.authorize(retryOther);
  assert.equal(retriedOther.mailbox, recovered.mailbox);
  assert.equal((await store.revoke({ ...selection, peerProfileId: otherPeer.profileId, expectedRevision: 1, requireCurrent })).status, 'revoked');
  assert.equal(await retriedOther.withCurrent(() => assert.fail('the cached connection revived the retired peer')), null);
  assert.equal(await provider.authorize(retryOther), null);
  assert.equal((await provider.authorize(retryPrimary)).mailbox, recovered.mailbox);
});

test('accepted consent reauthorizes selection after the Relay offers or reports an active route', async t => {
  for (const scenario of ['issue', 'lookup']) {
    await t.test(scenario, async subtest => {
      let selected = true;
      const f = await acceptedConsentWorkerFixture(subtest, (input, response, reply) => {
        if (input.op === 'confirmDirectConsent') reply(response, 200, { committed: true });
        else if (input.op === 'lookupDirectConsent') {
          assert.equal(scenario, 'lookup');
          selected = false;
          reply(response, 200, { active: true, sendRevision: 1, receiveRevision: 2, expiresAtMs: f.nowMs + 1000 });
        } else {
          assert.equal(scenario, 'issue');
          assert.equal(input.op, 'issueDirectConsent');
          selected = false;
          reply(response, 200, { digest: f.consentDigest, peerProfileId: f.peer.profileId,
            peerDeviceId: f.peer.deviceId, challengeExpiresAtMs: f.nowMs + 1000 });
        }
        return true;
      });
      const authorize = scope => ({ ...f.authorized(scope), withCurrent: work => selected ? work() : null });
      if (scenario === 'issue') assert.equal(await f.issue({ authorize }), null);
      else {
        const result = await f.process({ authorize });
        assert.deepEqual(result.activeSnapshots, []);
        assert.equal(result.awaitingActiveLookup.length, 1, 'an earlier confirmation remains historical');
      }
      assert.equal(selected, false, 'the stale reply must be observed after the synchronized selection change');
    });
  }
});

test('accepted consent offers reject a replaced peer or selected route and a revoked local binding', async t => {
  for (const reason of ['peer-profile', 'peer-device', 'route', 'binding', 'before-handoff', 'before-result']) {
    await t.test(reason, async subtest => {
      const f = await acceptedConsentWorkerFixture(subtest, async (input, response, reply) => {
        assert.equal(input.op, 'issueDirectConsent');
        assert.ok(['peer-profile', 'peer-device', 'before-result'].includes(reason));
        if (reason === 'before-result') await f.removeFriend();
        reply(response, 200, { digest: f.consentDigest,
          peerProfileId: reason === 'peer-profile' ? hexId('6') : f.peer.profileId,
          peerDeviceId: reason === 'peer-device' ? hexId('8') : f.peer.deviceId,
          challengeExpiresAtMs: f.nowMs + 100 });
        return true;
      });
      const alternate = reason === 'route' ? await f.open('https://different.pawtalk.net') : null;
      const result = await f.issue({ authorize(scope) {
        const authority = f.authorized(scope);
        return { ...authority, mailbox: alternate ?? authority.mailbox,
          binding: reason === 'binding' ? hexId('5') : authority.binding,
          async withCurrent(handoff) {
            if (reason === 'before-handoff') await f.removeFriend();
            return handoff();
          },
        };
      } });
      assert.equal(result, null);
      assert.equal(f.relay.seen.some(({ op }) => op === 'issueDirectConsent'), ['peer-profile', 'peer-device', 'before-result'].includes(reason));
    });
  }
});

test('accepted consent independently refreshes active lookup authority and releases the writer before each reply', async t => {
  let confirmations = 0;
  let lookups = 0;
  const authorizedOperations = [];
  const sendRevision = 11;
  const receiveRevision = 13;
  const f = await acceptedConsentWorkerFixture(t, async (input, response, reply) => {
    await f.storage.transaction(tx => tx.putState('consent-test', 'writer-available', Buffer.of(1)));
    if (input.op === 'confirmDirectConsent') {
      assert.deepEqual(input, { op: 'confirmDirectConsent', digest: f.consentDigest });
      reply(response, 200, { committed: ++confirmations > 1 });
    } else {
      assert.deepEqual(input, { op: 'lookupDirectConsent', digest: f.consentDigest });
      reply(response, 200, ++lookups === 1 ? { active: false } :
        { active: true, sendRevision, receiveRevision, expiresAtMs: f.nowMs + 1000 });
    }
    return true;
  });
  const authorize = scope => {
    authorizedOperations.push(scope.operation);
    return { ...f.authorized(scope), ...(scope.operation === 'lookup' && { expiresAtMs: f.nowMs + 500 }) };
  };
  assert.deepEqual(await f.process({ authorize }), { status: 'processed', pending: 1, awaitingActiveLookup: [], activeSnapshots: [] });
  const inactive = await f.process({ authorize });
  assert.equal(inactive.status, 'processed');
  assert.equal(inactive.pending, 0);
  assert.equal(inactive.awaitingActiveLookup.length, 1);
  assert.deepEqual(inactive.activeSnapshots, []);
  const { status, context, binding } = inactive.awaitingActiveLookup[0];
  assert.equal(status, 'awaiting-active-lookup');
  const active = await f.process({ authorize });
  assert.deepEqual(active, { status: 'processed', pending: 0, awaitingActiveLookup: [], activeSnapshots: [
    { status: 'active-snapshot', context, binding, sendRevision, receiveRevision, observedAtMs: f.nowMs, expiresAtMs: f.nowMs + 500 },
  ] });
  assert.deepEqual(authorizedOperations, ['confirm', 'confirm', 'lookup', 'confirm', 'lookup']);
  assert.equal(confirmations, 3);
  assert.equal(lookups, 2);
});

test('historical confirmation cannot substitute for an authorized unexpired active lookup', async t => {
  for (const reason of ['rotated-digest', 'revoked-lease', 'changed-friendship', 'expired-result']) {
    await t.test(reason, async subtest => {
      const f = await acceptedConsentWorkerFixture(subtest, (input, response, reply) => {
        if (input.op === 'confirmDirectConsent') reply(response, 200, { committed: true });
        else {
          assert.equal(reason, 'expired-result');
          assert.deepEqual(input, { op: 'lookupDirectConsent', digest: f.consentDigest });
          reply(response, 200, { active: true, sendRevision: 4, receiveRevision: 5, expiresAtMs: f.nowMs });
        }
        return true;
      });
      let authorityCurrent = true;
      const result = await f.process({ authorize(scope) {
        const authority = f.authorized(scope);
        if (scope.operation !== 'lookup') return authority;
        return { ...authority, digest: reason === 'rotated-digest' ? hexId('e') : authority.digest,
          requireCurrent: () => authorityCurrent,
          async withCurrent(handoff) {
            if (reason === 'revoked-lease') authorityCurrent = false;
            if (reason === 'changed-friendship') await f.removeFriend();
            return handoff();
          },
        };
      } });
      assert.deepEqual(result.activeSnapshots, []);
      assert.equal(result.awaitingActiveLookup.length, reason === 'changed-friendship' ? 0 : 1);
      assert.deepEqual(f.relay.seen.slice(2).map(({ op }) => op),
        reason === 'expired-result' ? ['confirmDirectConsent', 'lookupDirectConsent'] : ['confirmDirectConsent']);
    });
  }
});

test('accepted consent denies wrong binding, wrong TLS route, lost job, and stopped foreground handoff', async t => {
  for (const reason of ['binding', 'route', 'closed', 'removed', 'provider-revoked', 'stopped']) {
    await t.test(reason, async subtest => {
      const f = await acceptedConsentWorkerFixture(subtest, () => assert.fail('stale consent reached the Relay'));
      const alternate = reason === 'route' ? await f.open('https://different.pawtalk.net') : undefined;
      if (reason === 'closed') f.mailbox.close();
      let providerLive = true;
      const result = await f.process({ authorize(scope) {
        const base = f.authorized(scope);
        return {
          ...base,
          ...(reason === 'binding' && { binding: hexId('e') }),
          ...(alternate && { mailbox: alternate }),
          requireCurrent: () => providerLive && base.requireCurrent(),
          async withCurrent(handoff) {
            if (reason === 'removed') await f.removeFriend();
            if (reason === 'provider-revoked') providerLive = false;
            if (reason === 'stopped') f.controller.abort();
            await handoff();
          },
        };
      } });
      assert.deepEqual(result, { status: reason === 'stopped' ? 'stopped' : 'processed',
        pending: reason === 'stopped' ? 0 : 1, awaitingActiveLookup: [], activeSnapshots: [] });
      assert.equal(f.relay.seen.some(({ op }) => op === 'confirmDirectConsent'), false);
    });
  }
});

test('accepted consent discards a result when the foreground closes after network handoff', { timeout: 5000 }, async t => {
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const f = await acceptedConsentWorkerFixture(t, async (input, response, reply) => {
    assert.deepEqual(input, { op: 'confirmDirectConsent', digest: f.consentDigest });
    entered.resolve();
    await release.promise;
    if (!response.destroyed) reply(response, 200, { committed: true });
    return true;
  });
  const attempt = f.process();
  try {
    await entered.promise;
    f.controller.abort();
    assert.deepEqual(await attempt, { status: 'stopped', pending: 0, awaitingActiveLookup: [], activeSnapshots: [] });
  } finally {
    release.resolve();
  }
});

test('accepted consent leaves a saturated mailbox pending and retries once a slot opens', async t => {
  const f = await acceptedConsentWorkerFixture(t, (input, response, reply) => {
    assert.ok(['confirmDirectConsent', 'lookupDirectConsent'].includes(input.op));
    assert.equal(input.digest, f.consentDigest);
    reply(response, 200, input.op === 'confirmDirectConsent' ? { committed: true } : { active: false });
    return true;
  });
  const release = Promise.withResolvers();
  const occupied = Array.from({ length: 8 }, () => f.mailbox.confirmDirectConsent({ digest: f.consentDigest }, {
    async withSend() { await release.promise; },
  }));
  const settled = Promise.allSettled(occupied);
  try {
    assert.deepEqual(await f.process(), { status: 'processed', pending: 1, awaitingActiveLookup: [], activeSnapshots: [] });
    assert.equal(f.relay.seen.some(({ op }) => op === 'confirmDirectConsent'), false);
  } finally {
    release.resolve();
    await settled;
  }
  const reply = await f.process();
  assert.equal(reply.pending, 0);
  assert.equal(reply.awaitingActiveLookup.length, 1);
});

test('inbox verifies an independent attachment reference and saves the file before issuing a durable receipt', async t => {
  const sender = resolutionProfile(hexId('1'));
  const recipient = resolutionProfile(hexId('2'));
  const envelopeId = hexId('3');
  const fileId = hexId('4');
  const originAuthorization = hexId('5');
  const recipientAuthorization = hexId('6');
  const expiresAtMs = Date.now() + 60_000;
  const incoming = { senderProfileId: sender.profileId, senderDeviceId: sender.deviceId, recipientProfileId: recipient.profileId,
    recipientDeviceId: recipient.deviceId, envelopeId };
  const wireAddress = { senderId: sender.profileId, senderDeviceId: sender.deviceId, envelopeId };
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-incoming-relay-file-'));
  const outgoingDirectory = path.join(directory, 'outgoing');
  const incomingDirectory = path.join(directory, 'incoming');
  await fs.mkdir(outgoingDirectory);
  await fs.mkdir(incomingDirectory);
  const input = path.join(directory, 'fixture');
  const payload = Buffer.from('Synthetic incoming file for Relay receipt testing');
  await fs.writeFile(input, payload);
  const source = await fs.open(input, 'r');
  t.after(async () => {
    await source.close();
    for (const media of [outgoingDirectory, incomingDirectory]) {
      for (const name of await fs.readdir(media)) await fs.unlink(path.join(media, name));
      await fs.rmdir(media);
    }
    await fs.unlink(input);
    await fs.rmdir(directory);
  });
  const manifest = await persistFriendsSealedFile({ directory: outgoingDirectory, storage: resolutionStorage(t, sender.profileId),
    ownerProfileId: sender.profileId, source, requireCurrent: () => true,
    context: { fileId, messageId: hexId('7'), originProfileId: sender.profileId, originDeviceId: sender.deviceId, originAuthorization,
      peerProfileId: recipient.profileId, plaintextBytes: payload.length, kind: 'file', mediaType: 'text/plain', originalName: 'fixture.txt' } });
  const sealed = await fs.readFile(path.join(outgoingDirectory, `${fileId}.sealed`));
  const corrupt = Buffer.from(sealed);
  corrupt[0] ^= 1;
  let referenceReads = 0;
  let downloads = 0;
  let acknowledgements = 0;
  let receipts = 0;
  let decrypted = 0;
  let encryptedReceipts = 0;
  let failReceipt = true;
  const routeRevision = 17;
  const server = await fixture(t, (request, response, reply) => {
    switch (request.op) {
      case 'pending':
        reply(response, 200, { items: [{ ...wireAddress, expiresAtMs }], nextCursor: null });
        break;
      case 'fetch':
        reply(response, 200, { ciphertext: bytes.toString('base64'), expiresAtMs });
        break;
      case 'fetchAttachmentReference':
        assert.deepEqual(request, { op: request.op, ...wireAddress, objectId });
        reply(response, 200, { objectId, routeRevision: ++referenceReads === 1 ? routeRevision + 1 : routeRevision, expiresAtMs });
        break;
      case 'fetchAttachment':
        assert.deepEqual(request, { op: request.op, ...wireAddress, objectId, offset: 0 });
        response.writeHead(200, attachmentReplyHeaders(sealed.length, 0));
        response.end(++downloads === 1 ? corrupt : sealed);
        break;
      case 'acknowledge':
        assert.equal(request.digest, digest);
        assert.equal(receipts, 2);
        acknowledgements++;
        reply(response, 200, { ok: true });
        break;
      default: assert.fail(request.op);
    }
    return true;
  }, undefined, { profileId: recipient.profileId, deviceId: recipient.deviceId, scopes: 8 }, true, false, '1', undefined, '1', '1');

  const reference = { objectId, routeRevision, expiresAtMs, relayId: server.expected.relayId, generationId: server.expected.generationId };
  const persisted = new Map();
  const openStorage = () => resolutionStorage(t, recipient.profileId, false, persisted);
  let raw = openStorage();
  const delivery = () => raw.delivery(tx => ({
    async decryptMessage(address, packet) {
      assert.deepEqual(packet, bytes);
      await tx.putState('fixture-ratchet', 'receive', Buffer.of(++decrypted));
      return encodeDMFileEnvelope(address, manifest, { recipientAuthorization, reference });
    },
    async encryptReceipt(address, plaintext) {
      assert.deepEqual(plaintext, encodeDMReceipt(address, digest));
      assert.equal((await fs.readdir(incomingDirectory)).filter(name => name.endsWith('.sealed')).length, 1);
      await tx.putState('fixture-ratchet', 'receipt', Buffer.of(++encryptedReceipts));
      return receiptPacket;
    },
  }));
  const reverse = await fixture(t, async (request, response, reply) => {
    assert.deepEqual(request, { op: 'submit', recipientId: sender.profileId, recipientDeviceId: sender.deviceId,
      envelopeId, expiresAtMs, ciphertext: receiptPacket.toString('base64') });
    const names = await fs.readdir(incomingDirectory);
    assert.equal(names.length, 1);
    assert.deepEqual(await fs.readFile(path.join(incomingDirectory, names[0])), sealed);
    receipts++;
    if (failReceipt) response.destroy();
    else reply(response, 200, { sequence: '9' });
    return true;
  }, undefined, { profileId: recipient.profileId, deviceId: recipient.deviceId, scopes: 4, relayId: hexId('9') });
  const inbox = await server.open();
  const selected = { ...wireAddress, expiresAtMs, relayId: reference.relayId, generationId: reference.generationId, packetDigest: digest };
  const selectedAttachment = { directory: incomingDirectory, originAuthorization, recipientAuthorization,
    mayReceive: () => true, shouldDownload: () => true };
  for (const [selection, attempted] of [
    [{ ...selected, generationId: hexId('9') }, false],
    [{ ...selected, packetDigest: hexId('9') }, true],
    [selected, true],
  ]) {
    const before = server.seen.length;
    assert.deepEqual(await processRelayInboxPage({ inbox, local: recipient, selected: selection,
      resolvePeer: () => ({ storage: delivery(), attachment: selectedAttachment }),
    }), { processed: 0, deferred: 0, failed: attempted ? 1 : 0, skipped: 0, nextCursor: null });
    assert.deepEqual(server.seen.slice(before), attempted ? [{ op: 'fetch', ...wireAddress }] : []);
    assert.equal(decrypted, 0);
  }
  for (let attempt = 0; attempt < 4; attempt++) {
    if (attempt === 1) {
      await raw.close();
      raw = openStorage();
    }
    if (attempt === 3) {
      failReceipt = false;
      // Simulate a lost local publication before the first receipt could be
      // acknowledged. An exact receipt retry must restore the file first.
      const names = await fs.readdir(incomingDirectory);
      assert.equal(names.length, 1);
      await fs.unlink(path.join(incomingDirectory, names[0]));
    }
    const receiptRoute = await reverse.open();
    try {
      if (attempt === 2) {
        const before = server.seen.length;
        const withheld = await processRelayInboxPage({ inbox, local: recipient, selected,
          resolvePeer: () => ({ storage: delivery(), receiptRoute,
            attachment: { ...selectedAttachment, shouldDownload: () => false } }) });
        assert.deepEqual(withheld, { processed: 0, deferred: 1, failed: 0, skipped: 0, nextCursor: null });
        assert.deepEqual(server.seen.slice(before).map(({ op }) => op), ['fetch', 'fetchAttachmentReference']);
        assert.equal(receipts, 0);
      }
      const before = server.seen.length;
      const prioritized = attempt >= 2;
      const outcome = await processRelayInboxPage({ inbox, local: recipient,
        ...(prioritized && { selected }),
        resolvePeer: () => ({ storage: delivery(), receiptRoute: receiptRoute,
          attachment: prioritized ? selectedAttachment
            : { directory: incomingDirectory, originAuthorization, recipientAuthorization, mayReceive: () => true } }) });
      assert.deepEqual(outcome, { processed: attempt === 3 ? 1 : 0, deferred: attempt === 3 ? 0 : 1,
        failed: 0, skipped: 0, nextCursor: null });
      if (prioritized) assert.deepEqual(server.seen.slice(before).map(({ op }) => op),
        ['fetch', 'fetchAttachmentReference', 'fetchAttachment', ...(attempt === 3 ? ['acknowledge'] : [])]);
    } finally {
      receiptRoute.close();
    }
    assert.equal(decrypted, 1);
    assert.equal(encryptedReceipts, attempt > 1 ? 1 : 0);
    assert.equal(acknowledgements, attempt === 3 ? 1 : 0);
    if (attempt < 2) assert.deepEqual(await fs.readdir(incomingDirectory), []);
  }
  inbox.close();
  assert.equal(referenceReads, 5);
  assert.equal(downloads, 3);
  assert.equal(receipts, 2);
  await raw.transaction(tx => tx.removeIncomingHistory({ profileId: recipient.profileId, peerId: sender.profileId,
    messageId: manifest.file.messageId }));
  assert.equal((await fs.readdir(incomingDirectory)).length, 1);
  assert.deepEqual(await processFriendsMediaDeletions({ storage: raw, directory: incomingDirectory,
    profileId: recipient.profileId, requireCurrent: () => true }), { removed: 1, more: false });
  assert.deepEqual(await fs.readdir(incomingDirectory), []);
});

test('sealed outbox reserves, resumes and submits exact bytes through authenticated TLS across lost replies', async t => {
  const local = resolutionProfile(hexId('1'));
  const peer = resolutionProfile(hexId('2'));
  const nowMs = 1_800_000_000_000;
  const expiresAtMs = nowMs + 60_000;
  const originAuthorization = hexId('c');
  const recipientAuthorization = hexId('d');
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-relay-file-'));
  const payload = Buffer.alloc(1024 * 1024 + 39, 7);
  const input = path.join(directory, 'fixture');
  await fs.writeFile(input, payload);
  t.after(async () => {
    for (const name of await fs.readdir(directory)) await fs.unlink(path.join(directory, name));
    await fs.rmdir(directory);
  });
  const disk = new Map();
  let raw = resolutionStorage(t, local.profileId, true, disk);
  const pairs = new FriendsPairStore({ storage: raw, localProfileId: local.profileId });
  const pair = { localProfileId: local.profileId, peerProfileId: peer.profileId, blocked: false,
    closedThroughMs: 0, revision: 1, changedAtMs: nowMs - 2000, friendSinceMs: nowMs - 2000,
    requests: [{ requestId: hexId('4'), requestDigest: hexId('5'), senderProfileId: local.profileId,
      recipientProfileId: peer.profileId, issuedAtMs: nowMs - 3000, expiresAtMs, status: 'accepted' }] };
  assert.equal(await pairs.compareAndSetPair(local.profileId, peer.profileId, null, { peerRoot: peer.root, peerTrust: 'tofu', pair }), true);
  const { messageId, status } = await queueFriendsFileIntent({ directory, storage: raw, profileId: local.profileId,
    deviceId: local.deviceId, sourcePath: input, peerId: peer.profileId, originAuthorization, expectedPairRevision: 1,
    requireCurrent: () => true, now: () => nowMs });
  assert.equal(status, 'queued');
  await fs.unlink(input);
  const { items: [{ fileId }] } = await listFriendsFileIntents({ storage: raw, ...local });
  const manifest = await raw.transaction(tx => readFriendsSealedManifestFromTransaction(tx, { ownerProfileId: local.profileId, fileId }));
  const sealedBytes = await fs.readFile(path.join(directory, `${fileId}.sealed`));
  const reservations = [];
  const submissions = [];
  const transmissions = [];
  const firstUpload = Promise.withResolvers();
  const releaseUpload = Promise.withResolvers();
  let offset = 0;
  let state = 'reserved';
  const routeRevision = 81;
  const progress = () => ({ objectId, state, offset });
  const relay = await fixture(t, (request, response, reply) => {
    switch (request.op) {
      case 'reserveAttachmentV2':
        reservations.push(request);
        if (reservations.length === 1) response.destroy();
        else reply(response, 200, { objectId, state, routeRevision });
        break;
      case 'attachmentUploadOffset':
        assert.equal(request.objectId, objectId);
        if (offset === 0) assert.deepEqual(transmissions, [], 'an offset probe is not a file transmission');
        reply(response, 200, progress());
        break;
      case 'finishAttachmentUpload':
        assert.equal(request.objectId, objectId);
        assert.equal(offset, sealedBytes.length);
        state = 'published';
        reply(response, 200, progress());
        break;
      case 'submitWithAttachments':
        assert.equal(state, 'published');
        submissions.push(request);
        if (submissions.length === 1) response.destroy();
        else reply(response, 200, { sequence: '53' });
        break;
      default: assert.fail(request.op);
    }
    return true;
  }, undefined, { profileId: local.profileId, deviceId: local.deviceId,
    relayStorageHeader: () => reservations.length < 2 ? 'volatile' : 'persistent' }, true, false, '1', async (request, response, reply) => {
    assert.equal(request.headers['pawtalk-attachment-id'], objectId);
    assert.equal(request.headers['pawtalk-attachment-offset'], String(offset));
    response.writeContinue();
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const chunk = Buffer.concat(chunks);
    assert.deepEqual(chunk, sealedBytes.subarray(offset, offset + chunk.length));
    const firstChunk = offset === 0;
    offset += chunk.length;
    if (firstChunk) {
      firstUpload.resolve();
      await releaseUpload.promise;
      response.destroy();
    }
    else reply(response, 200, progress());
  }, '1', '1');
  let encryptions = 0;
  const bindCrypto = tx => ({ async encryptMessage(address, plain) {
    assert.deepEqual(decodeDMFileEnvelope(address, plain, { originAuthorization, recipientAuthorization,
      reference: { relayId: relay.expected.relayId, generationId: relay.expected.generationId,
        objectId, routeRevision, expiresAtMs } }).manifest, manifest);
    await tx.putState('fixture-ratchet', 'advance', Buffer.of(++encryptions));
    return bytes;
  } });
  let authorized = true;
  let selectedRevision = routeRevision;
  let clock = nowMs;
  const dispatch = () => processFriendsFileOutboxPage({ storage: raw, local, directory, now: () => clock, mayProceed: () => true,
    onTransmit(scope) {
      const observed = { ...scope, finished: 0 };
      transmissions.push(observed);
      return () => { observed.finished++; };
    },
    resolveTargets: scope => {
      assert.equal(scope.originAuthorization, originAuthorization);
      assert.equal(scope.messageId, messageId);
      return [{ deviceId: peer.deviceId, recipientAuthorization, expiresAtMs, relay: relay.options(), routeRevision: selectedRevision, bindCrypto,
        withCurrent: callback => callback(), requireCurrent: () => authorized, supportsRecipient: () => true }];
    } });
  assert.equal((await dispatch()).deferred, 1);
  assert.equal(encryptions, 0);
  assert.deepEqual(transmissions, [], 'reservation alone did not start a file transmission');
  await raw.close();
  raw = resolutionStorage(t, local.profileId, true, disk);
  const firstDispatch = dispatch();
  try {
    const reached = await Promise.race([firstUpload.promise.then(() => true), firstDispatch.then(() => false)]);
    assert.equal(reached, true, 'the staged file reached its first upload');
    assert.equal(transmissions.length, 1);
    const [transmission] = transmissions;
    assert.deepEqual([transmission.peerId, transmission.messageId, transmission.pairRevision, transmission.finished],
      [peer.profileId, messageId, 1, 0]);
    assert.equal(transmission.requireCurrent(), true);
    authorized = false;
    assert.equal(transmission.requireCurrent(), false);
    authorized = true;
  } finally {
    releaseUpload.resolve();
  }
  assert.equal((await firstDispatch).deferred, 1);
  assert.deepEqual(transmissions.map(({ finished, requireCurrent }) => [finished, requireCurrent()]), [[1, false]]);
  assert.equal(encryptions, 1);
  assert.equal(offset, sealedBytes.length);
  authorized = false;
  const requests = relay.seen.length;
  assert.equal((await dispatch()).deferred, 1);
  assert.equal(relay.seen.length, requests);
  assert.equal(transmissions.length, 1, 'a revoked route did not report a new file transmission');
  authorized = true;
  assert.equal((await dispatch()).accepted, 1);
  assert.deepEqual(transmissions.map(({ finished, requireCurrent }) => [finished, requireCurrent()]), [[1, false], [1, false]]);
  const { envelopeId } = reservations[0];
  assert.deepEqual(reservations, Array(2).fill({ op: 'reserveAttachmentV2', requestId: envelopeId,
    recipientId: peer.profileId, recipientDeviceId: peer.deviceId, envelopeId, expiresAtMs,
    ciphertextBytes: manifest.ciphertextBytes, digest: manifest.ciphertextDigest, routeRevision }));
  assert.deepEqual(submissions, Array(2).fill({ op: 'submitWithAttachments', recipientId: peer.profileId,
    recipientDeviceId: peer.deviceId, envelopeId, expiresAtMs,
    ciphertext: bytes.toString('base64'), attachmentIds: [objectId] }));
  assert.equal(encryptions, 1);
  const history = await raw.transaction(tx => tx.readOutgoingHistory({ profileId: local.profileId, peerId: peer.profileId, messageId, nowMs }));
  assert.equal(history.deliveryStatus, 'relay-accepted');
  assert.equal(history.relayStorage, 'persistent', 'class belongs to the exact successful submit, not the volatile reservation');
  const afterAccept = relay.seen.length;
  assert.equal((await dispatch()).deferred, 1);
  assert.equal(relay.seen.length, afterAccept);
  clock += 30_000;
  selectedRevision++;
  assert.equal((await dispatch()).deferred, 1);
  assert.equal(relay.seen.length, afterAccept);
  selectedRevision = routeRevision;
  assert.equal((await dispatch()).accepted, 1);
  assert.deepEqual(submissions, Array(3).fill(submissions[0]));
  assert.equal(encryptions, 1);
});

async function seedResolution(t, local, peer, route, direction, nowMs, requestId, timeline = false, temporaryRoom) {
  const expiresAtMs = nowMs + 60_000;
  const locator = { direction, localProfileId: local.profileId, localDeviceId: local.deviceId, peerProfileId: peer.profileId,
    peerDeviceId: peer.deviceId, requestId, requestDigest: hexId('9'), expiresAtMs, peerRoot: peer.root,
    peerSignalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 24)]).toString('base64url'),
    ...(temporaryRoom ? { temporaryRoom } : { route }) };
  const outgoing = direction === 'outgoing';
  const request = { requestId, requestDigest: locator.requestDigest, senderProfileId: outgoing ? local.profileId : peer.profileId,
    recipientProfileId: outgoing ? peer.profileId : local.profileId, issuedAtMs: nowMs - 2000, expiresAtMs, status: 'pending' };
  const pair = { peerRoot: peer.root, peerTrust: 'tofu', pair: { localProfileId: local.profileId, peerProfileId: peer.profileId,
    blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: request.issuedAtMs, friendSinceMs: null, requests: [request] } };
  const storage = resolutionStorage(t, local.profileId, timeline);
  const pairs = new FriendsPairStore({ storage, localProfileId: local.profileId });
  await storage.transaction(async tx => {
    assert.equal(await saveFirstContactReturnFromTransaction(tx, locator), true);
    assert.equal(await pairs.compareAndSetPairFromTransaction(tx, local.profileId, peer.profileId, null, pair), true);
  });
  return { request, locator, storage, pairs };
}

for (const loss of ['socket loss', 'local acknowledgement write failure']) test(`response transport commits a signed result before ACK and retries after ${loss} without fetching again`, async t => {
  const local = resolutionProfile(hexId('1'));
  const peer = resolutionProfile(hexId('2'));
  const requestId = hexId('b');
  const encodedCiphertext = bytes.toString('base64');
  const nowMs = 1_800_000_000_000;
  const expiresAtMs = nowMs + 30_000;
  let fetches = 0;
  let acks = 0;
  const relay = await fixture(t, async (input, response, reply) => {
    if (input.op === 'fetchFriendResolution') {
      fetches++;
      assert.deepEqual(input, { op: 'fetchFriendResolution', requestId });
      reply(response, 200, { ciphertext: encodedCiphertext, expiresAtMs });
    } else {
      assert.deepEqual(input, { op: 'acknowledgeFriendResolution', requestId, digest });
      const saved = await pairs.readPair(local.profileId, peer.profileId);
      assert.equal(saved.pair.requests[0].status, 'accepted');
      assert.deepEqual(await storage.transaction(tx => tx.getState('response-test', 'ratchet')), Buffer.of(1));
      if (++acks === 1 && loss === 'socket loss') response.destroy();
      else reply(response, 200, { ok: true });
    }
    return true;
  }, undefined, { scopes: 1, profileId: local.profileId, deviceId: local.deviceId }, true, true);
  const origin = 'https://relay.pawtalk.net';
  const mailbox = await relay.open({ origin });
  const route = readAuthenticatedFriendResolutionRoute(mailbox, local, 'receive');
  const { request, locator, storage, pairs } = await seedResolution(t, local, peer, route, 'outgoing', nowMs, requestId);
  const prepared = preparePrivateFriendResolution({ request, kind: 'accept', actorProfileId: peer.profileId,
    actorRoot: peer.root, issuedAtMs: nowMs - 1000 });
  const proof = { ...prepared.proof, signature: sign(null, prepared.frame, peer.privateKey).toString('base64url') };
  let opened = 0;
  let held = false;
  let authorized = true;
  let failMarker = loss === 'local acknowledgement write failure';
  const workerStorage = { transaction(work, beforeCommit) {
    return storage.transaction(tx => work({ ...tx, async insertState(space, key, value) {
      await tx.insertState(space, key, value);
      if (failMarker && space === 'friends-resolution-inbox-ack') { failMarker = false; throw new Error('Fixture ACK marker write failed'); }
    } }), beforeCommit);
  } };
  const worker = connection => createFirstContactResolutionTransport({ storage: workerStorage, mailbox: connection, local, localRoot: local.root,
    now: () => nowMs, policy: 'community-members', maximumRequests: 8, directConsentRoute: route,
    authorizePending: actual => held && actual.requestDigest === request.requestDigest,
    async withCurrent(expected, callback) {
      assert.deepEqual(expected, locator);
      assert.equal(held, false);
      held = true;
      try { return await callback(); } finally { held = false; }
    },
    requireCurrent(expected) { assert.deepEqual(expected, locator); return held && authorized; },
    async openPacket({ tx, address: packet, ciphertext, peerSignalPublicKey }) {
      assert.equal(held, true);
      assert.equal(packet.senderDeviceId, peer.deviceId);
      assert.equal(packet.recipientDeviceId, local.deviceId);
      assert.equal(peerSignalPublicKey, locator.peerSignalPublicKey);
      assert.deepEqual(ciphertext, bytes);
      opened++;
      await tx.insertState('response-test', 'ratchet', Buffer.of(1));
      return encodeFirstContactResolutionPacket(proof);
    } });
  const selection = { peerProfileId: peer.profileId, requestId };
  assert.deepEqual(await worker(mailbox).receive(selection), { status: 'committed', decision: 'friends', acknowledged: false });
  const readConsentJobs = () => storage.transaction(tx => listPendingAcceptedConsentsFromTransaction(tx, {
    storage, localProfileId: local.profileId, nowMs,
  }));
  const [consent] = await readConsentJobs();
  assert.equal(consent.requestId, requestId);
  assert.equal(consent.peerDeviceId, peer.deviceId);
  assert.deepEqual(consent.route, route);
  const reconnected = await relay.open({ origin });
  authorized = false;
  assert.deepEqual(await worker(reconnected).receive(selection), { status: 'authority-expired' });
  authorized = true;
  assert.deepEqual(await worker(reconnected).receive(selection), { status: 'duplicate', acknowledged: true });
  assert.deepEqual(await worker(reconnected).receive(selection), { status: 'duplicate', acknowledged: true });
  assert.deepEqual(await readConsentJobs(), [consent]);
  assert.equal(fetches, 1);
  assert.equal(opened, 1);
  assert.equal(acks, 2);
  const alternate = await relay.open({ origin: 'https://other.pawtalk.net' });
  assert.deepEqual(await worker(alternate).receive(selection), { status: 'route-unavailable' });
  assert.equal(acks, 2);
});

test('temporary response fences pinned fetch, commit and ACK to one exact room', async t => {
  const local = resolutionProfile(hexId('1'));
  const peer = resolutionProfile(hexId('2'));
  const requestId = hexId('b');
  const nowMs = 1_800_000_000_000;
  const expiresAtMs = nowMs + 30_000;
  let fetches = 0;
  let acks = 0;
  let opens = 0;
  let held = false;
  let active = true;
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op === 'fetchFriendResolution') {
      assert.deepEqual(input, { op: 'fetchFriendResolution', requestId });
      if (++fetches === 1) active = false;
      reply(response, 200, { ciphertext: bytes.toString('base64'), expiresAtMs });
    } else {
      assert.deepEqual(input, { op: 'acknowledgeFriendResolution', requestId, digest });
      if (++acks === 1) active = false;
      reply(response, 200, { ok: true });
    }
    return true;
  }, undefined, { scopes: 1, profileId: local.profileId, deviceId: local.deviceId, relayStorageHeader: 'volatile' }, true, true);
  const mailbox = await relay.open({ origin: 'https://192.168.1.1:19000' });
  const transportRoute = readAuthenticatedFriendResolutionRoute(mailbox, local, 'receive');
  const temporaryRoom = { serverId: '4'.repeat(32), authorityId: hexId('6'),
    relayId: transportRoute.relayId, generationId: transportRoute.generationId };
  const { request, locator, storage, pairs } = await seedResolution(t, local, peer, undefined, 'outgoing', nowMs, requestId, false, temporaryRoom);
  const prepared = preparePrivateFriendResolution({ request, kind: 'accept', actorProfileId: peer.profileId,
    actorRoot: peer.root, issuedAtMs: nowMs - 1000 });
  const proof = { ...prepared.proof, signature: sign(null, prepared.frame, peer.privateKey).toString('base64url') };
  const worker = overrides => createFirstContactResolutionTransport({ storage, mailbox, local, localRoot: local.root,
    temporaryRoom, transportRoute, now: () => nowMs, policy: 'community-members', maximumRequests: 8,
    authorizePending: actual => held && actual.requestDigest === request.requestDigest, requireCurrent: () => true,
    async withCurrent(expected, work) {
      assert.deepEqual(expected, locator);
      assert.equal(held, false);
      held = true;
      try { return await work(() => held && active); } finally { held = false; }
    },
    async openPacket({ tx }) {
      assert.equal(held && active, true);
      opens++;
      await tx.insertState('response-test', 'ratchet', Buffer.of(1));
      return encodeFirstContactResolutionPacket(proof);
    }, ...overrides });
  const selection = { peerProfileId: peer.profileId, requestId };
  assert.deepEqual(await worker({ temporaryRoom: { ...temporaryRoom, authorityId: hexId('7') } }).receive(selection),
    { status: 'route-unavailable' });
  assert.deepEqual(await worker({ transportRoute: { ...transportRoute, tlsFingerprint: hexId('8') } }).receive(selection),
    { status: 'route-unavailable' });
  assert.deepEqual(await worker({ withCurrent: (_locator, work) => work() }).receive(selection), { status: 'authority-expired' });
  assert.deepEqual([fetches, opens, acks], [0, 0, 0]);
  assert.deepEqual(await worker().receive(selection), { status: 'authority-expired' });
  assert.equal((await pairs.readPair(local.profileId, peer.profileId)).pair.requests[0].status, 'pending');
  assert.deepEqual([fetches, opens, acks], [1, 0, 0]);
  active = true;
  assert.deepEqual(await worker().receive(selection), { status: 'committed', decision: 'friends', acknowledged: false });
  active = true;
  assert.deepEqual(await worker().receive(selection), { status: 'duplicate', acknowledged: true });
  assert.deepEqual(await worker().receive(selection), { status: 'duplicate', acknowledged: true });
  assert.deepEqual([fetches, opens, acks], [2, 1, 2]);
});

test('temporary consent retains the exact offer, observes authenticated activity and retries the same revocation', async t => {
  const local = resolutionProfile(hexId('1'));
  const peer = resolutionProfile(hexId('2'));
  const requestId = hexId('b');
  const nowMs = 1_800_000_000_000;
  const expiresAtMs = nowMs + 120_000;
  const firstOffer = { digest: hexId('e'), challengeExpiresAtMs: nowMs + 20_000, routeExpiresAtMs: expiresAtMs };
  const renewedOffer = { digest: hexId('f'), challengeExpiresAtMs: nowMs + 25_000, routeExpiresAtMs: expiresAtMs };
  const refreshOffer = { digest: hexId('a'), challengeExpiresAtMs: nowMs + 80_000, routeExpiresAtMs: expiresAtMs };
  const peerProof = friendSenderFacts().roster;
  const peerAuthority = createHash('sha256').update(friendsRosterWriterFrame(peerProof.root, peerProof.approval))
    .update(Buffer.from(peerProof.approval.signature, 'base64url')).digest('hex');
  const peerRosterHead = createHash('sha256').update(friendsRosterRecordFrame(peerProof.root, peerAuthority, peerProof.record))
    .update(Buffer.from(peerProof.record.signature, 'base64url')).digest('hex');
  const initialHeads = { localRosterHead: hexId('5'), peerRosterHead };
  const nextHeads = { localRosterHead: initialHeads.localRosterHead, peerRosterHead: hexId('8') };
  const staleProof = { ...peerProof, record: { ...peerProof.record, signature: Buffer.alloc(64, 21).toString('base64url') } };
  let headStale = false, refreshLane = false, bothConfirmed = false;
  let lookups = 0;
  let offer = firstOffer;
  const active = { sendRevision: 3, receiveRevision: 4, expiresAtMs };
  const refreshed = { sendRevision: 4, receiveRevision: 5, expiresAtMs };
  let at = nowMs, denyIssue = true, confirmed = false, loseLookup = false, authorityLive = true, retiredChallengeLookup = false;
  let acquired = 0, released = 0;
  const revocations = [];
  const relay = await fixture(t, async (input, response, reply) => {
    if (input.op === 'issueDirectConsent') {
      assert.deepEqual(input, { op: 'issueDirectConsent', requesterId: local.profileId, requestId, includeRouteExpiry: true });
      if (denyIssue) reply(response, 403, {});
      else reply(response, 200, { ...offer, peerProfileId: peer.profileId, peerDeviceId: peer.deviceId });
    } else if (input.op === 'confirmDirectConsent') {
      assert.deepEqual(input, { op: 'confirmDirectConsent', digest: offer.digest });
      assert.deepEqual((await entries())[0].offer, offer, 'exact offer must commit before confirmation handoff');
      reply(response, 200, { committed: confirmed });
    } else if (input.op === 'getDirectConsentRefreshRoster') {
      assert.deepEqual(input, { op: 'getDirectConsentRefreshRoster', digest: offer.digest, knownRevision: 1, knownHead: peerRosterHead });
      reply(response, 200, { roster: headStale ? staleProof : peerProof, chain: [] });
    } else if (input.op === 'issueDirectConsentRefresh') {
      assert.deepEqual(input, { op: 'issueDirectConsentRefresh', digest: renewedOffer.digest });
      reply(response, 200, { ...refreshOffer, ...nextHeads, peerProfileId: peer.profileId, peerDeviceId: peer.deviceId });
    } else if (input.op === 'confirmDirectConsentRefresh') {
      assert.deepEqual(input, { op: 'confirmDirectConsentRefresh', digest: refreshOffer.digest, anchorDigest: renewedOffer.digest });
      assert.deepEqual((await entries())[0].refresh, { offer: refreshOffer, rosterHeads: nextHeads });
      reply(response, 200, { committed: bothConfirmed });
    } else if (input.op === 'lookupDirectConsent') {
      lookups++;
      if (input.digest === refreshOffer.digest && refreshLane) {
        reply(response, 200, bothConfirmed ? { active: true, ...refreshed } : { active: false });
      } else if (at >= firstOffer.challengeExpiresAtMs && offer === firstOffer) {
        assert.deepEqual(input, { op: 'lookupDirectConsent', digest: offer.digest });
        retiredChallengeLookup = true;
        offer = renewedOffer;
        reply(response, 200, { active: false });
      } else {
        assert.deepEqual(input, { op: 'lookupDirectConsent', digest: offer.digest });
        if (loseLookup) authorityLive = false;
        reply(response, 200, { active: true, ...active });
      }
    } else {
      assert.equal(input.op, 'invalidateDirectConsent');
      assert.equal(input.digest, offer.digest);
      assert.match(input.requestId, /^[a-f0-9]{64}$/);
      revocations.push(input);
      if (revocations.length === 1) response.destroy();
      else reply(response, 200, { ok: true });
    }
    return true;
  }, undefined, { scopes: 12, profileId: local.profileId, deviceId: local.deviceId, relayStorageHeader: 'volatile',
    directConsentRefreshHeader: '1', directConsentRefreshRosterHeader: '1' },
  true, true, undefined, undefined, undefined, undefined, '1', '1');
  const origin = 'https://192.168.1.1:19000';
  const temporaryRoom = { serverId: '4'.repeat(32), authorityId: hexId('6'),
    relayId: relay.expected.relayId, generationId: relay.expected.generationId };
  const { request, storage, pairs } = await seedResolution(t, local, peer, undefined, 'outgoing', nowMs, requestId, false, temporaryRoom);
  const prepared = preparePrivateFriendResolution({ request, kind: 'accept', actorProfileId: peer.profileId,
    actorRoot: peer.root, issuedAtMs: nowMs - 1000 });
  const proof = { ...prepared.proof, signature: sign(null, prepared.frame, peer.privateKey).toString('base64url') };
  assert.deepEqual(await commitFirstContactResolutionPacket({ storage, localProfileId: local.profileId, localRoot: local.root,
    localDeviceId: local.deviceId, peerProfileId: peer.profileId, peerDeviceId: peer.deviceId, requestId, envelopeId: requestId,
    expiresAtMs: nowMs + 30_000, temporaryRoom, ciphertext: bytes, now: () => at, requireCurrent: () => true,
    authorizePending: () => true, policy: 'community-members', maximumRequests: 8,
    openPacket: () => encodeFirstContactResolutionPacket(proof) }), { status: 'committed', decision: 'friends' });
  const entries = () => storage.transaction(tx => listTemporaryConsentsFromTransaction(tx, { localProfileId: local.profileId, nowMs: at }));
  async function acquire({ entry, locator, verifyEntry, operation }) {
      assert.deepEqual(locator.temporaryRoom, temporaryRoom);
      assert.deepEqual(entry.binding, temporaryRoom);
      assert.equal(operation, entry.active ? (refreshLane ? 'refresh' : 'revoke') : 'issue');
      assert.equal(await storage.transaction(verifyEntry), true);
      const mailbox = await relay.open({ origin });
      const route = readAuthenticatedDirectMailboxRoute(mailbox, local.profileId, local.deviceId, 'send');
      acquired++;
      return { mailbox, route, expiresAtMs, requireCurrent: () => authorityLive,
        rosterHeads: refreshLane ? nextHeads : initialHeads,
        rosterDiscovery: { knownRevision: 1, knownHead: peerRosterHead,
          matches: ({ roster, chain }) => roster.record.signature === peerProof.record.signature && chain.length === 0 },
        withCurrent: work => work(() => authorityLive),
        release() { released++; mailbox.close(); } };
  }
  const process = () => processTemporaryFriendsConsents({ storage, localProfileId: local.profileId, now: () => at,
    requireCurrent: () => true, acquire, ...(refreshLane && { acquireRefresh: acquire }) });
  assert.deepEqual(await process(), { pending: 1, activeChanged: false });
  assert.equal((await entries())[0].offer, undefined);
  denyIssue = false;
  assert.deepEqual(await process(), { pending: 1, activeChanged: false });
  assert.deepEqual((await entries())[0].offer, offer);
  confirmed = true;
  loseLookup = true;
  at = firstOffer.challengeExpiresAtMs + 1;
  assert.deepEqual(await process(), { pending: 1, activeChanged: false });
  assert.equal(retiredChallengeLookup, true);
  assert.deepEqual((await entries())[0].offer, renewedOffer);
  assert.equal((await entries())[0].active, undefined);
  authorityLive = true;
  loseLookup = false;
  headStale = true;
  const beforeStale = lookups;
  assert.deepEqual(await process(), { pending: 1, activeChanged: false });
  assert.equal(lookups, beforeStale + 1, 'stale peer proof cannot reach the second lookup');
  assert.equal((await entries())[0].active, undefined);
  assert.equal((await entries())[0].rosterHeads, undefined);
  headStale = false;
  const beforeExact = lookups;
  assert.deepEqual(await process(), { pending: 0, activeChanged: true });
  assert.equal(lookups, beforeExact + 2, 'active lookup must surround the exact peer proof');
  assert.deepEqual((await entries())[0].active, active);
  assert.deepEqual((await entries())[0].rosterHeads, initialHeads);
  at = request.expiresAtMs + 1;
  assert.deepEqual(await process(), { pending: 0, activeChanged: false });
  assert.deepEqual((await entries())[0].active, active);
  assert.equal(revocations.length, 0, 'original request expiry does not invalidate active friends');
  refreshLane = true;
  assert.deepEqual(await process(), { pending: 1, activeChanged: false });
  assert.deepEqual((await entries())[0].offer, renewedOffer);
  bothConfirmed = true;
  assert.deepEqual(await process(), { pending: 0, activeChanged: true });
  assert.deepEqual((await entries())[0].active, refreshed);
  assert.deepEqual((await entries())[0].rosterHeads, nextHeads);
  offer = refreshOffer;
  refreshLane = false;

  const previous = await pairs.readPair(local.profileId, peer.profileId);
  assert.equal(await pairs.compareAndSetPair(local.profileId, peer.profileId, previous, { ...previous, pair: {
    ...previous.pair, blocked: true, closedThroughMs: at, revision: previous.pair.revision + 1,
    changedAtMs: at, friendSinceMs: null, requests: previous.pair.requests.map(row => ({ ...row, status: 'closed' })),
  } }), true);
  assert.deepEqual(await process(), { pending: 1, activeChanged: false });
  assert.deepEqual(await process(), { pending: 0, activeChanged: true });
  assert.deepEqual(await process(), { pending: 0, activeChanged: false });
  assert.equal(revocations.length, 2);
  assert.deepEqual(revocations[0], revocations[1]);
  assert.equal(released, acquired);
});

test('temporary room inbox reuses the authenticated sweep lease for Whisper, receipt and ACK', async t => {
  const local = resolutionProfile(hexId('1'));
  const peer = resolutionProfile(hexId('2'));
  const requestId = hexId('b');
  const nowMs = Date.now();
  const expiresAtMs = nowMs + 30_000;
  const reference = { senderId: peer.profileId, senderDeviceId: peer.deviceId, envelopeId: hexId('3') };
  const incompatible = { ...reference, envelopeId: hexId('4') };
  const target = { senderProfileId: peer.profileId, senderDeviceId: peer.deviceId,
    recipientProfileId: local.profileId, recipientDeviceId: local.deviceId, envelopeId: reference.envelopeId };
  const ciphertext = Buffer.of(2, 0x31);
  const receipt = Buffer.of(2, 0x32);
  const packetDigest = createHash('sha256').update(ciphertext).digest('hex');
  let fetched = reference;
  let decryptions = 0, acquisitions = 0, releases = 0;
  let authorityLive = true;
  const relay = await fixture(t, async (input, response, reply) => {
    if (input.op === 'pending') reply(response, 200, { items: [{ ...fetched, expiresAtMs }], nextCursor: null });
    else if (input.op === 'fetch') {
      assert.deepEqual(input, { op: 'fetch', ...fetched });
      reply(response, 200, { ciphertext: (fetched === reference ? ciphertext : Buffer.of(3, 0x31)).toString('base64'), expiresAtMs });
    } else if (input.op === 'submit') {
      assert.deepEqual(input, { op: 'submit', recipientId: peer.profileId, recipientDeviceId: peer.deviceId,
        envelopeId: reference.envelopeId, expiresAtMs, ciphertext: receipt.toString('base64'), routeRevision: 7 });
      const saved = await storage.transaction(tx => tx.getIncoming(target));
      assert.equal(saved.digest, packetDigest);
      reply(response, 200, { sequence: '1' });
    } else {
      assert.deepEqual(input, { op: 'acknowledge', ...reference, digest: packetDigest });
      reply(response, 200, { ok: true });
    }
    return true;
  }, undefined, { scopes: 12, profileId: local.profileId, deviceId: local.deviceId, relayStorageHeader: 'volatile' });
  const temporaryRoom = { serverId: '4'.repeat(32), authorityId: hexId('6'),
    relayId: relay.expected.relayId, generationId: relay.expected.generationId };
  const { request, locator, storage } = await seedResolution(t, local, peer, undefined, 'outgoing', nowMs, requestId, true, temporaryRoom);
  const prepared = preparePrivateFriendResolution({ request, kind: 'accept', actorProfileId: peer.profileId,
    actorRoot: peer.root, issuedAtMs: nowMs - 1000 });
  const proof = { ...prepared.proof, signature: sign(null, prepared.frame, peer.privateKey).toString('base64url') };
  assert.deepEqual(await commitFirstContactResolutionPacket({ storage, localProfileId: local.profileId, localRoot: local.root,
    localDeviceId: local.deviceId, peerProfileId: peer.profileId, peerDeviceId: peer.deviceId, requestId, envelopeId: requestId,
    expiresAtMs, temporaryRoom, ciphertext: bytes, now: () => nowMs, requireCurrent: () => true,
    authorizePending: () => true, policy: 'community-members', maximumRequests: 8,
    openPacket: () => encodeFirstContactResolutionPacket(proof) }), { status: 'committed', decision: 'friends' });
  const routeBinding = { digest: hexId('e'), sendRevision: 7, receiveRevision: 8 };
  await storage.transaction(async tx => {
    const [job] = await listTemporaryConsentsFromTransaction(tx, { localProfileId: local.profileId, nowMs });
    const apply = (entry, next) => saveTemporaryConsentFromTransaction(tx, { ...next, entry, localProfileId: local.profileId, nowMs });
    const stored = await apply(job, { offer: { digest: routeBinding.digest, challengeExpiresAtMs: nowMs + 1000, routeExpiresAtMs: expiresAtMs } });
    assert.ok(await apply(stored, { active: { sendRevision: routeBinding.sendRevision, receiveRevision: routeBinding.receiveRevision, expiresAtMs } }));
  });
  class PublicKey {
    static deserialize(value) { return new PublicKey(value); }
    constructor(value) { this.value = Buffer.from(value); }
    serialize() { return Buffer.from(this.value); }
    equals(other) { return this.value.equals(other.value); }
  }
  class PrivateKey extends PublicKey {
    static deserialize(value) { return new PrivateKey(value); }
    getPublicKey() { return new PublicKey(Buffer.concat([Buffer.of(5), this.value])); }
  }
  class SignalStore {}
  const api = { PublicKey, PrivateKey,
    ProtocolAddress: { new: (name, deviceId) => ({ name: () => name, deviceId: () => deviceId }) },
    CiphertextMessageType: { Whisper: 2, PreKey: 3 }, SignalMessage: { deserialize: packet => packet },
    SessionStore: SignalStore, IdentityKeyStore: SignalStore,
    PreKeyStore: SignalStore, SignedPreKeyStore: SignalStore, KyberPreKeyStore: SignalStore,
    async signalDecrypt() {
      decryptions++;
      return encodeDMText(target, hexId('5'), 'Synthetic temporary room text', undefined, undefined,
        temporaryTextWireDigest({ temporaryRoom, routeBinding }));
    },
    async signalDecryptPreKey() { assert.fail('Temporary room attempted a prekey session'); },
    async signalEncrypt(plain) {
      assert.equal(JSON.parse(plain.toString()).kind, 'saved');
      return { type: () => 2, serialize: () => receipt.subarray(1) };
    },
  };
  await storage.transaction(tx => provisionDMSignalIdentity(tx, { ...local, registrationId: 7 }, new PrivateKey(Buffer.alloc(32, 21))));
  const controller = new AbortController();
  const inboxProvider = createTemporaryFriendsDirectInbox({ api, devices: { get: async () => local },
    async acquireRoute(input) {
      acquisitions++;
      assert.deepEqual(input.temporaryRoom, temporaryRoom);
      assert.deepEqual(input.expectedRouteBinding, routeBinding);
      const mailbox = await relay.open({ origin: 'https://192.168.1.1:19000' });
      const route = readAuthenticatedDirectMailboxRoute(mailbox, local.profileId, local.deviceId, 'receive');
      return { mailbox, pin: locator.peerSignalPublicKey, expiresAtMs, routeBinding,
        context: { localProfileId: local.profileId, localDeviceId: local.deviceId, peerProfileId: peer.profileId, peerDeviceId: peer.deviceId,
          temporaryRoom, route, direction: 'outgoing' }, continueExistingSession: true,
        requireCurrent: () => authorityLive && input.requireCurrent(),
        withCurrent: work => work(() => authorityLive && input.requireCurrent()),
        release() { releases++; mailbox.close(); } };
    } });
  const snapshot = Promise.withResolvers();
  const stop = inboxProvider.subscribeRoutes({ profileId: local.profileId, deviceId: local.deviceId, storage, signal: controller.signal,
    requireCurrent: () => true, replaceRoutes(routes) { snapshot.resolve(routes); } });
  t.after(() => { controller.abort(); stop(); });
  const [route] = await snapshot.promise;
  assert.equal(route.supportsSelection, false);
  assert.equal(route.origin, undefined);
  const inbox = await route.open(controller.signal);
  let copiedMarker;
  let peerError;
  const page = () => route.processPage({ inbox, local, signal: controller.signal, mayProceed: () => true,
    async resolvePeer(address, signal, _fetchIdentity, marker, envelopeId) {
      assert.equal(inboxProvider.handlesRoute(marker), true);
      assert.equal(marker.origin, undefined);
      copiedMarker = marker;
      const resolved = await inboxProvider.resolvePeer({ address, route: marker, envelopeId, signal, store: storage, requireCurrent: () => true });
      assert.deepEqual(resolved.temporary, { temporaryRoom, routeBinding });
      assert.equal(resolved.attachment, undefined);
      assert.equal(resolved.isEstablishedPacket, undefined);
      return { ...resolved, storage: { async transaction(work, beforeCommit) {
        try {
          return await resolved.withCurrent(() => resolved.storage.transaction(work, () => { resolved.beforeCommit(); beforeCommit?.(); }));
        } catch (error) {
          peerError = error;
          throw error;
        }
      } } };
    } });
  const firstPage = await page();
  assert.equal(firstPage.processed, 1, peerError?.stack ?? JSON.stringify({ firstPage, decryptions, ops: relay.seen.map(({ op }) => op) }));
  assert.equal(inboxProvider.handlesRoute(copiedMarker), false);
  fetched = incompatible;
  assert.equal((await page()).failed, 1);
  assert.equal(decryptions, 1);
  assert.equal(acquisitions, 1);
  assert.equal(relay.seen.filter(item => item.op === 'submit').length, 1);
  assert.equal(relay.seen.filter(item => item.op === 'acknowledge').length, 1);
  authorityLive = false;
  await assert.rejects(async () => page(), /authority unavailable/);
  stop();
  route.close(inbox);
  assert.equal(releases, 1);
});

for (const when of ['before fetch handoff', 'before ACK handoff', 'after ACK handoff']) test(`incoming response honors a local block ${when}`, async t => {
  const local = resolutionProfile(hexId('1'));
  const peer = resolutionProfile(hexId('2'));
  const requestId = hexId('b');
  const nowMs = 1_800_000_000_000;
  const expiresAtMs = nowMs + 30_000;
  let fetches = 0;
  let acks = 0;
  const relay = await fixture(t, async (input, response, reply) => {
    if (input.op === 'fetchFriendResolution') {
      fetches++;
      reply(response, 200, { ciphertext: bytes.toString('base64'), expiresAtMs });
    } else {
      assert.equal(input.op, 'acknowledgeFriendResolution');
      acks++;
      if (when === 'after ACK handoff') await block();
      reply(response, 200, { ok: true });
    }
    return true;
  }, undefined, { scopes: 1, profileId: local.profileId, deviceId: local.deviceId }, true, true);
  const mailbox = await relay.open({ origin: 'https://relay.pawtalk.net' });
  const route = readAuthenticatedFriendResolutionRoute(mailbox, local, 'receive');
  const { request, storage, pairs } = await seedResolution(t, local, peer, route, 'outgoing', nowMs, requestId);
  const prepared = preparePrivateFriendResolution({ request, kind: 'accept', actorProfileId: peer.profileId,
    actorRoot: peer.root, issuedAtMs: nowMs - 1000 });
  const proof = { ...prepared.proof, signature: sign(null, prepared.frame, peer.privateKey).toString('base64url') };
  async function block() {
    const previous = await pairs.readPair(local.profileId, peer.profileId);
    assert.equal(previous.pair.blocked, false);
    assert.equal(await pairs.compareAndSetPair(local.profileId, peer.profileId, previous, { ...previous, pair: { ...previous.pair,
      blocked: true, closedThroughMs: nowMs, revision: previous.pair.revision + 1, changedAtMs: nowMs, friendSinceMs: null,
      requests: previous.pair.requests.map(row => ({ ...row, status: 'closed' })) } }), true);
  }
  let fences = 0;
  let opens = 0;
  const worker = createFirstContactResolutionTransport({ storage, mailbox, local, localRoot: local.root, policy: 'community-members',
    maximumRequests: 8, now: () => nowMs, requireCurrent: () => true, authorizePending: () => true,
    async withCurrent(_locator, work) {
      fences++;
      if ((when === 'before fetch handoff' && fences === 2) || (when === 'before ACK handoff' && fences === 5)) await block();
      return work();
    },
    async openPacket() { opens++; return encodeFirstContactResolutionPacket(proof); } });
  const selection = { peerProfileId: peer.profileId, requestId };
  const result = await worker.receive(selection);
  if (when === 'before fetch handoff') {
    assert.deepEqual(result, { status: 'authority-expired' });
    assert.equal(fetches, 0);
    assert.equal(opens, 0);
    assert.equal(acks, 0);
  } else {
    const alreadySent = when === 'after ACK handoff';
    assert.deepEqual(result, { status: 'committed', decision: 'friends', acknowledged: alreadySent });
    assert.deepEqual(await worker.receive(selection), { status: 'duplicate', acknowledged: alreadySent });
    assert.equal(fetches, 1);
    assert.equal(opens, 1);
    assert.equal(acks, alreadySent ? 1 : 0);
  }
  const pair = await pairs.readPair(local.profileId, peer.profileId);
  assert.equal(pair.pair.blocked, true);
  assert.equal(pair.pair.requests[0].status, 'closed');
});

test('response transport retries the exact packet and fences handoff against a local block', async t => {
  const local = resolutionProfile(hexId('1'));
  const peer = resolutionProfile(hexId('2'));
  const requestId = hexId('b');
  const nowMs = 1_800_000_000_000;
  let submissions = 0;
  let pairs;
  const relay = await fixture(t, async (input, response, reply) => {
    assert.deepEqual(input, { op: 'submitFriendResolution', requestId, requesterId: peer.profileId,
      ciphertext: bytes.toString('base64'), expiresAtMs: nowMs + 60_000 });
    // A relay response can wait for another local operation to finish.
    assert.equal((await pairs.readPair(local.profileId, peer.profileId)).pair.revision, 2);
    if (++submissions === 1) response.destroy();
    else reply(response, 200, { sequence: '8', expiresAtMs: nowMs + 50_000 });
    return true;
  }, undefined, { scopes: 2, profileId: local.profileId, deviceId: local.deviceId }, true, true);
  const mailbox = await relay.open({ origin: 'https://relay.pawtalk.net' });
  const route = readAuthenticatedFriendResolutionRoute(mailbox, local, 'send');
  const seeded = await seedResolution(t, local, peer, route, 'incoming', nowMs, requestId);
  const { request, storage } = seeded;
  pairs = seeded.pairs;
  const selection = { peerProfileId: peer.profileId, requestId };
  let encrypted = 0;
  const staged = await stageFirstContactResolution({ storage, local, localRoot: local.root, ...selection, kind: 'accept',
    expectedPairRevision: 1, authorityExpiresAtMs: nowMs + 45_000, requireCurrent: () => true,
    authorizePending: actual => actual.requestDigest === request.requestDigest, policy: 'community-members', maximumRequests: 8,
    now: () => nowMs,
    issueResolution({ issuedAtMs, kind }) {
      const prepared = preparePrivateFriendResolution({ request, kind, actorProfileId: local.profileId, actorRoot: local.root, issuedAtMs });
      return { status: 'issued-resolution', proof: { ...prepared.proof,
        signature: sign(null, prepared.frame, local.privateKey).toString('base64url') } };
    },
    api: { CiphertextMessageType: { Whisper: bytes[0] }, PublicKey: { deserialize: raw => ({ serialize: () => raw }) } },
    bindSignal: () => () => ({ encryptMessage() { encrypted++; return bytes; } }),
  });
  assert.deepEqual(staged, { status: 'staged', envelopeId: requestId });
  const transactionScope = new AsyncLocalStorage();
  const transaction = storage.transaction.bind(storage);
  t.mock.method(storage, 'transaction', callback => transaction(tx => transactionScope.run(tx, () => callback(tx))));
  const protectedHandoffs = [];
  const sendRequest = https.request;
  t.mock.method(https, 'request', function (url, options, callback) {
    if (options?.headers?.Authorization) protectedHandoffs.push(Boolean(transactionScope.getStore()));
    return sendRequest.call(this, url, options, callback);
  });
  let authorized = true;
  const worker = (connection, withCurrent = (_locator, callback) => callback()) =>
    createFirstContactResolutionTransport({ storage, mailbox: connection, local, now: () => nowMs,
      requireCurrent: () => authorized, withCurrent });
  const accepted = { status: 'relay-accepted', sequence: '8', expiresAtMs: nowMs + 50_000 };
  assert.deepEqual(await worker(mailbox).submit(selection), { status: 'retry' });
  const reconnected = await relay.open({ origin: route.origin });
  authorized = false;
  assert.deepEqual(await worker(reconnected).submit(selection), { status: 'authority-expired' });
  authorized = true;
  assert.deepEqual(await worker(reconnected).submit(selection), accepted);

  let checks = 0;
  const result = await worker(reconnected, async (_locator, callback) => {
    if (++checks === 2) {
      const current = await pairs.readPair(local.profileId, peer.profileId);
      const blocked = applyFriendshipEvent({ localProfileId: local.profileId, peerProfileId: peer.profileId,
        previous: current.pair, nowMs, maximumRequests: 8,
        event: { kind: 'block', actorProfileId: local.profileId, expectedRevision: current.pair.revision } });
      assert.equal(blocked.decision, 'blocked');
      assert.equal(await pairs.compareAndSetPair(local.profileId, peer.profileId, current, { ...current, pair: blocked.nextState }), true);
    }
    return callback();
  }).submit(selection);
  assert.deepEqual(result, { status: 'authority-expired' });
  assert.equal(checks, 2);
  assert.deepEqual(protectedHandoffs, [true, true]);
  assert.equal(submissions, 2);
  assert.equal(encrypted, 1);
});

test('ordinary DM submission reuses the staged bytes and fences the network handoff against a committed block', async t => {
  const local = resolutionProfile(hexId('1'));
  const peer = resolutionProfile(hexId('2'));
  const requestId = hexId('b');
  const nowMs = 1_800_000_000_000;
  const expiresAtMs = nowMs + 60_000;
  const outgoing = { senderProfileId: local.profileId, senderDeviceId: local.deviceId,
    recipientProfileId: peer.profileId, recipientDeviceId: peer.deviceId, envelopeId: hexId('c') };
  const otherOutgoing = { ...outgoing, envelopeId: hexId('e') };
  const firstHandoff = Promise.withResolvers();
  const releaseHandoff = Promise.withResolvers();
  let submissions = 0;
  let pairs;
  const relay = await fixture(t, async (input, response, reply) => {
    assert.deepEqual(input, { op: 'submit', recipientId: peer.profileId, recipientDeviceId: peer.deviceId,
      envelopeId: outgoing.envelopeId, expiresAtMs, ciphertext: bytes.toString('base64') });
    assert.equal((await pairs.readPair(local.profileId, peer.profileId)).pair.blocked, false);
    if (++submissions === 1) {
      firstHandoff.resolve();
      await releaseHandoff.promise;
      response.destroy();
    }
    else if (submissions === 2) reply(response, 503, { error: 'unavailable' });
    else reply(response, 200, { sequence: '18' });
    return true;
  }, undefined, { scopes: 6, profileId: local.profileId, deviceId: local.deviceId, relayStorageHeader: 'volatile' }, true, true);
  const mailbox = await relay.open({ origin: 'https://relay.pawtalk.net' });
  const route = readAuthenticatedFriendResolutionRoute(mailbox, local, 'send');
  const seed = await seedResolution(t, local, peer, route, 'incoming', nowMs, requestId, true);
  const { storage } = seed;
  pairs = seed.pairs;
  const pending = await pairs.readPair(local.profileId, peer.profileId);
  const transition = applyFriendshipEvent({ localProfileId: local.profileId, peerProfileId: peer.profileId,
    previous: pending.pair, nowMs, maximumRequests: 8,
    event: { kind: 'accept', actorProfileId: local.profileId, requestId, requestDigest: seed.request.requestDigest } });
  assert.equal(transition.decision, 'friends');
  assert.equal(await pairs.compareAndSetPair(local.profileId, peer.profileId, pending, { ...pending, pair: transition.nextState }), true);
  let encrypted = 0;
  const delivery = storage.delivery(() => ({
    encryptMessage(target, plaintext, options) {
      encrypted++;
      assert.deepEqual(target, target.envelopeId === outgoing.envelopeId ? outgoing : otherOutgoing);
      assert.equal(JSON.parse(plaintext.toString()).text, 'Synthetic ordinary DM');
      assert.equal(options.requireWhisper, true);
      return bytes;
    },
  }));
  const stage = { storage: delivery, address: outgoing, messageId: hexId('d'), text: 'Synthetic ordinary DM',
    expiresAtMs, requireCurrent: () => true, now: () => nowMs };
  const history = createFriendsHistoryService({ readIdentity: async () => local, openStore: async () => storage,
    mayRead: () => true, now: () => nowMs, messaging: {
      stage({ store, messageId, text, requireCurrent }) {
        return stageOutgoingDMText({ ...stage, storage: store.delivery(() => ({ encryptMessage() { encrypted++; return bytes; } })),
          messageId, text, requireCurrent });
      },
    } });
  const openHistory = () => history.conversation({ peerId: peer.profileId });
  const activity = () => storage.transaction(tx => tx.readConversationActivity({ profileId: local.profileId, peerId: peer.profileId }));
  const initialHistory = await openHistory();
  assert.equal(await activity(), 0);
  const sent = await history.sendConversation({ peerId: peer.profileId, text: stage.text, token: initialHistory.sendToken });
  assert.equal(sent.status, 'queued');
  const outgoingItem = { messageId: sent.messageId, text: stage.text, sequence: null, direction: 'outgoing', sentAtMs: nowMs };
  assert.deepEqual(sent.item, { ...outgoingItem, deliveryStatus: 'queued' });
  assert.equal(await activity(), 1);
  assert.equal((await stageOutgoingDMText({ ...stage, messageId: sent.messageId })).status, 'already-staged');
  assert.equal(await activity(), 1);
  assert.equal((await stageOutgoingDMText({ ...stage, address: otherOutgoing, messageId: hexId('f') })).status, 'staged');
  assert.equal(await activity(), 2);
  await storage.transaction(tx => tx.saveIncoming({ senderProfileId: peer.profileId, senderDeviceId: peer.deviceId,
    recipientProfileId: local.profileId, recipientDeviceId: local.deviceId, envelopeId: hexId('a') },
  { messageId: sent.messageId, text: 'Incoming body with the same logical ID', digest, receipt: bytes }));
  const mixed = await openHistory();
  assert.equal(await activity(), 3);
  assert.equal(mixed.unreadFrom, 1);
  assert.deepEqual(mixed.items.map(item => [item.direction, item.sequence, item.deliveryStatus]),
    [[undefined, 1, undefined], ['outgoing', null, 'queued'], ['outgoing', null, 'queued']]);
  assert.equal(typeof mixed.readToken, 'string');
  const deliveryStatuses = (...messageIds) => history.deliveryStatuses({ peerId: peer.profileId,
    token: mixed.deliveryToken, messageIds });
  const payload = { recipientId: peer.profileId, recipientDeviceId: peer.deviceId,
    envelopeId: outgoing.envelopeId, expiresAtMs, ciphertext: bytes };
  for (const guard of ['invalid', [], { beforeSend() {}, unrecognized: true }, { beforeSend() {}, withSend() {} }]) {
    await assert.rejects(mailbox.submit(payload, guard), invalid);
  }

  const transactionScope = new AsyncLocalStorage();
  const transaction = storage.transaction.bind(storage);
  t.mock.method(storage, 'transaction', callback => transaction(tx => transactionScope.run(tx, () => callback(tx))));
  const protectedHandoffs = [];
  const request = https.request;
  t.mock.method(https, 'request', function (url, options, callback) {
    if (options?.headers?.Authorization) protectedHandoffs.push(Boolean(transactionScope.getStore()));
    return request.call(this, url, options, callback);
  });
  const transmissions = [];
  let routeLive = true;
  const onTransmit = scope => {
    const observation = { ...scope, finished: 0 };
    transmissions.push(observation);
    if (transmissions.length === 2) throw new Error('test observer failure');
    return () => {
      observation.finished++;
      if (transmissions.length === 3) throw new Error('test finalizer failure');
    };
  };
  const submit = (connection, withCurrent = callback => callback(), address = outgoing) => submitStagedRelayDMText({
    storage, mailbox: connection, address, withCurrent, requireCurrent: () => true, now: () => nowMs, onTransmit,
  });
  const batch = { storage, local, mayProceed: () => true, now: () => nowMs, onTransmit };
  const observed = [];
  let released = 0;
  const release = async () => { released++; };
  const resolveRoute = connection => address => {
    observed.push(address.envelopeId);
    return address.envelopeId === outgoing.envelopeId
      ? { mailbox: connection, withCurrent: callback => callback(), requireCurrent: () => routeLive, release } : null;
  };
  const firstSend = processRelayOutboxPage({ ...batch, resolveRoute: resolveRoute(mailbox) });
  try {
    const reached = await Promise.race([firstHandoff.promise.then(() => true), firstSend.then(() => false)]);
    assert.equal(reached, true, 'the staged text reached authenticated handoff');
    assert.equal(transmissions.length, 1);
    const [transmission] = transmissions;
    assert.deepEqual([transmission.peerId, transmission.messageId, transmission.pairRevision, transmission.finished],
      [peer.profileId, sent.messageId, transition.nextState.revision, 0]);
    assert.equal(transmission.requireCurrent(), true);
    routeLive = false;
    assert.equal(transmission.requireCurrent(), false);
    routeLive = true;
  } finally {
    releaseHandoff.resolve();
  }
  assert.deepEqual(await firstSend,
    { accepted: 0, delivered: 0, deferred: 2, failed: 0, nextCursor: null });
  assert.deepEqual(transmissions.map(({ finished, requireCurrent }) => [finished, requireCurrent()]), [[1, false]]);
  assert.deepEqual(await deliveryStatuses(sent.messageId), { status: 'ready', items: [{ messageId: sent.messageId, deliveryStatus: 'queued' }] });
  const reconnected = await relay.open({ origin: route.origin });
  assert.deepEqual(await processRelayOutboxPage({ ...batch, resolveRoute: resolveRoute(reconnected) }),
    { accepted: 0, delivered: 0, deferred: 2, failed: 0, nextCursor: null });
  assert.deepEqual(await deliveryStatuses(sent.messageId), { status: 'ready', items: [{ messageId: sent.messageId, deliveryStatus: 'queued' }] });
  assert.deepEqual(await processRelayOutboxPage({ ...batch, resolveRoute: resolveRoute(reconnected) }),
    { accepted: 1, delivered: 0, deferred: 1, failed: 0, nextCursor: null });
  assert.deepEqual(transmissions.map(({ finished, requireCurrent }) => [finished, requireCurrent()]),
    [[1, false], [0, false], [1, false]], 'observer errors do not change transport results or retain a live observation');
  assert.equal(await activity(), 3);
  assert.deepEqual(await deliveryStatuses(sent.messageId), { status: 'ready', items: [{ messageId: sent.messageId, deliveryStatus: 'relay-accepted', relayStorage: 'volatile' }] });
  assert.equal((await storage.transaction(tx => tx.getOutgoing(outgoing))).receiptDigest, null);
  assert.deepEqual(observed.sort(), [outgoing.envelopeId, outgoing.envelopeId, outgoing.envelopeId, otherOutgoing.envelopeId,
    otherOutgoing.envelopeId, otherOutgoing.envelopeId].sort());
  assert.equal(released, 3);
  let active = true;
  await assert.rejects(processRelayOutboxPage({ ...batch, mayProceed: () => active, resolveRoute() {
    active = false;
    return { mailbox: reconnected, withCurrent: callback => callback(), requireCurrent: () => true, release };
  } }), { name: 'Error' });
  assert.equal(released, 4);
  let receiptChecks = 0;
  assert.deepEqual(await submit(reconnected, async callback => {
    if (++receiptChecks === 2) assert.deepEqual(await acceptDMReceipt({ address: otherOutgoing, ciphertext: Buffer.of(1),
      storage: storage.delivery(() => ({ decryptReceipt() { return encodeDMReceipt(otherOutgoing, digest); } })) }), { duplicate: false });
    return callback();
  }, otherOutgoing), { status: 'delivered' });
  assert.equal(receiptChecks, 2);
  assert.deepEqual(await deliveryStatuses(hexId('f')), { status: 'ready', items: [{ messageId: hexId('f'), deliveryStatus: 'device-delivered' }] });
  assert.equal((await openHistory()).items.find(item => item.direction === 'outgoing' && item.messageId === sent.messageId).relayStorage, 'volatile');
  let inspections = 0;
  assert.deepEqual(await submit(reconnected, async callback => {
    if (++inspections === 2) {
      const current = await pairs.readPair(local.profileId, peer.profileId);
      const blocked = applyFriendshipEvent({ localProfileId: local.profileId, peerProfileId: peer.profileId,
        previous: current.pair, nowMs, maximumRequests: 8,
        event: { kind: 'block', actorProfileId: local.profileId, expectedRevision: current.pair.revision } });
      assert.equal(blocked.decision, 'blocked');
      assert.equal(await pairs.compareAndSetPair(local.profileId, peer.profileId, current, { ...current, pair: blocked.nextState }), true);
    }
    return callback();
  }), { status: 'authority-expired' });
  assert.equal(inspections, 2);
  assert.deepEqual(protectedHandoffs, [true, true, true]);
  assert.equal(encrypted, 2);
  assert.equal(submissions, 3);
});

test('interactive Relay retries exact staged bytes through the protected write and records only acceptance', async t => {
  const local = resolutionProfile(hexId('1'));
  const peer = resolutionProfile(hexId('2'));
  const nowMs = 1_800_000_000_000;
  const expiresAtMs = nowMs + 60_000;
  const address = { senderProfileId: local.profileId, senderDeviceId: local.deviceId,
    recipientProfileId: peer.profileId, recipientDeviceId: peer.deviceId, envelopeId: hexId('b') };
  const authorization = { originAuthorization: hexId('c'), recipientAuthorization: hexId('d') };
  const scope = { profileId: local.profileId, peerId: peer.profileId, authorProfileId: local.profileId,
    objectId: hexId('4'), rootMessageId: hexId('5'), rootEventId: hexId('6') };
  const closeDeviceRef = interactiveDeviceRef(local.deviceId, authorization.originAuthorization);
  const options = ['a', 'b'];
  const event = { id: scope.rootEventId, type: 'poll.create', parents: [], actorProfileId: local.profileId, options, closeDeviceRef };
  let submissions = 0;
  const relay = await fixture(t, (input, response, reply) => {
    assert.deepEqual(input, { op: 'submit', recipientId: peer.profileId, recipientDeviceId: peer.deviceId,
      envelopeId: address.envelopeId, ciphertext: bytes.toString('base64'), expiresAtMs, routeRevision: 3 });
    if (++submissions === 1) response.destroy();
    else reply(response, 200, { sequence: '18' });
    return true;
  }, undefined, { scopes: 6, profileId: local.profileId, deviceId: local.deviceId, relayStorageHeader: 'persistent' }, true, true);
  const mailbox = await relay.open({ origin: 'https://relay.pawtalk.net' });
  const verifiedRelay = readAuthenticatedDirectMailboxRoute(mailbox, local.profileId, local.deviceId, 'send');
  const returnRoute = readAuthenticatedFriendResolutionRoute(mailbox, local, 'send');
  const { storage, pairs, request: original } = await seedResolution(t, local, peer, returnRoute, 'incoming', nowMs, hexId('8'), true);
  const pending = await pairs.readPair(local.profileId, peer.profileId);
  const transition = applyFriendshipEvent({ localProfileId: local.profileId, peerProfileId: peer.profileId,
    previous: pending.pair, nowMs, maximumRequests: 8,
    event: { kind: 'accept', actorProfileId: local.profileId, requestId: original.requestId, requestDigest: original.requestDigest } });
  assert.equal(transition.decision, 'friends');
  assert.equal(await pairs.compareAndSetPair(local.profileId, peer.profileId, pending, { ...pending, pair: transition.nextState }), true);

  let sealed = 0;
  const outbox = createDMInteractiveOutbox({ profileId: local.profileId, deviceId: local.deviceId,
    storage: storage.delivery(() => ({ encryptMessage(target, plaintext, mode) {
      assert.deepEqual(target, address);
      assert.deepEqual(mode, { requireWhisper: true });
      assert.equal(JSON.parse(plaintext.toString()).body.event.id, event.id);
      sealed++;
      return bytes;
    } })), limits: { maxPayloadBytes: 4096, maxPendingEnvelopes: 4,
      journal: { maxEventBytes: 2048, maxEvents: 32, maxJournalBytes: 8192 } },
    requireCurrent: () => true, now: () => nowMs,
    authorizePeer({ address: target }) { assert.deepEqual(target, address); return { ...authorization, allowDefinitionV2: true }; },
    resolveObject: () => ({ scope, kind: 'poll', options, closeDeviceRef }),
  });
  assert.deepEqual(await outbox.stage({ address, expiresAtMs, body: { objectId: scope.objectId, rootMessageId: scope.rootMessageId,
    rootEventId: scope.rootEventId, authorProfileId: scope.authorProfileId, event, writerSequence: 1, previousWriterEventId: null,
    definition: { title: 'Test poll', labels: options.map(optionId => ({ optionId, label: optionId })), showInterim: false } } }),
  { status: 'staged', historyChanged: true });

  let routeCurrent = true;
  const transactionScope = new AsyncLocalStorage();
  const transaction = storage.transaction.bind(storage);
  t.mock.method(storage, 'transaction', callback => transaction(tx => transactionScope.run(tx, () => callback(tx))));
  const protectedHandoffs = [];
  const httpsRequest = https.request;
  t.mock.method(https, 'request', function(url, settings, callback) {
    if (settings?.headers?.Authorization) protectedHandoffs.push(Boolean(transactionScope.getStore()));
    return httpsRequest.call(this, url, settings, callback);
  });
  const route = (connection = mailbox) => ({ mailbox: connection, address, relayId: verifiedRelay.relayId,
    generationId: verifiedRelay.generationId, requireCurrent: () => routeCurrent, withCurrent: callback => callback() });
  const request = { storage, outbox, address, expiresAtMs, mayProceed: () => true, now: () => nowMs };
  const marker = () => storage.transaction(tx => tx.getState('dm-outgoing-relay-accepted', outgoingAcceptanceKey(address)));
  const expired = { status: 'authority-expired' };
  assert.deepEqual(await submitStagedRelayDMInteractive({ ...request, route: { ...route(), generationId: hexId('9') } }), expired);
  assert.deepEqual(await submitStagedRelayDMInteractive({ ...request,
    route: { ...route(), address: { ...address, recipientDeviceId: hexId('a') } } }), expired);
  let reads = 0;
  const replaced = { ...outbox, async readPrepared(tx, address) {
    const prepared = await outbox.readPrepared(tx, address);
    return ++reads === 2 ? { ...prepared, ciphertext: Buffer.of(7) } : prepared;
  } };
  assert.deepEqual(await submitStagedRelayDMInteractive({ ...request, route: route(), outbox: replaced }), expired);
  assert.equal(reads, 2);
  let guards = 0;
  assert.deepEqual(await submitStagedRelayDMInteractive({ ...request, route: { ...route(), withCurrent(callback) {
    if (++guards === 2) routeCurrent = false;
    return callback();
  } } }), expired);
  routeCurrent = true;
  assert.equal(guards, 2);
  assert.equal(submissions, 0);
  assert.deepEqual(protectedHandoffs, []);
  assert.equal(await marker(), null);

  const released = t.mock.fn();
  const scopedRoute = connection => ({ ...route(connection), routeRevision: 3, readPrepared: outbox.readPrepared, release: released });
  const discovery = { ...outbox, readPrepared() { assert.fail('a scoped retry cannot read prepared bytes without the route'); } };
  await assert.rejects(submitStagedRelayDMInteractive({ ...request, route: { ...route(), routeRevision: 3 } }), /scoped prepared reader/);
  assert.deepEqual(await submitStagedRelayDMInteractive({ ...request, outbox: discovery, route: scopedRoute(mailbox) }), { status: 'retry' });
  assert.equal(await marker(), null);
  const retry = await relay.open({ origin: verifiedRelay.origin });
  const accepted = [];
  assert.deepEqual(await processRelayInteractiveOutboxPage({ storage, outbox: discovery, local, pageLimit: 1, now: request.now,
    mayProceed: request.mayProceed, resolveRoute: () => scopedRoute(retry), onAccepted: (...args) => accepted.push(args) }),
  { accepted: 1, delivered: 0, deferred: 0, failed: 0, nextCursor: null });
  assert.deepEqual(accepted, [[address, expiresAtMs]]);
  assert.equal(released.mock.callCount(), 1);
  assert.deepEqual(protectedHandoffs, [true, true]);
  assert.equal(submissions, 2);
  assert.equal(sealed, 1);
  assert.deepEqual(await marker(), Buffer.of(1));
  const history = await storage.transaction(tx => tx.readOutgoingHistory({ profileId: local.profileId, peerId: peer.profileId,
    messageId: scope.rootMessageId, nowMs }));
  assert.equal(history.deliveryStatus, 'relay-accepted');
  assert.equal(history.relayStorage, 'persistent');
  assert.equal((await storage.transaction(tx => tx.getOutgoing(address))).receiptDigest, null);
});

test('an authenticated receive mailbox exports only its own pinned route', async t => {
  const relay = await fixture(t, undefined, undefined, { scopes: 2 });
  const mailbox = await relay.open();
  const scope = { profileId: relay.expected.profileId, deviceId: relay.expected.deviceId };
  const route = readAuthenticatedFriendRequestRoute(mailbox, scope);
  assert.deepEqual(route, { origin: relay.origin, relayId: relay.expected.relayId,
    generationId: relay.expected.generationId, tlsFingerprint: relay.expected.fingerprint });
  assert.equal(Object.isFrozen(route), true);
  assert.equal(readAuthenticatedFriendRequestRoute({ ...mailbox }, scope), null);
  assert.throws(() => readAuthenticatedFriendRequestRoute(mailbox, { ...scope, deviceId: hexId('9') }), denied);
  assert.throws(() => readAuthenticatedFriendRequestRoute(mailbox, { ...scope, profileId: hexId('9') }), denied);
  mailbox.close();
  assert.throws(() => readAuthenticatedFriendRequestRoute(mailbox, scope), denied);

  const sender = await fixture(t, undefined, undefined, { scopes: 1 });
  const senderMailbox = await sender.open();
  assert.throws(() => readAuthenticatedFriendRequestRoute(senderMailbox, sender.expected), denied);
});

test('first-contact roster chain requires receiver scope and an exact range before traffic', async t => {
  const sender = await fixture(t, undefined, undefined, { scopes: 1 });
  const outbound = await sender.open();
  await assert.rejects(outbound.fetchFriendRequestRosterChain(friendRosterRange), denied);
  assert.deepEqual(sender.seen.map(({ op }) => op), ['begin', 'finish']);
  const receiver = await fixture(t, undefined, undefined, { scopes: 2 });
  const inbound = await receiver.open();
  for (const invalidRange of [
    null,
    { ...friendRosterRange, unexpected: true },
    { ...friendRosterRange, senderId: receiver.expected.profileId },
    { ...friendRosterRange, requestId: hexId('A') },
    { ...friendRosterRange, knownHead: hexId('a').slice(1) },
    { ...friendRosterRange, rosterHead: friendRosterRange.knownHead },
    { ...friendRosterRange, knownRevision: '5' },
    { ...friendRosterRange, knownRevision: 0 },
    { ...friendRosterRange, knownRevision: 1.5 },
    { ...friendRosterRange, knownRevision: Number.MAX_SAFE_INTEGER },
    { ...friendRosterRange, knownRevision: 2 ** 53 },
  ]) await assert.rejects(inbound.fetchFriendRequestRosterChain(invalidRange), invalid);
  await assert.rejects(inbound.fetchFriendRequestRosterChain(friendRosterRange, { beforeSend() {}, withSend() {} }), invalid);
  await assert.rejects(inbound.fetchFriendRequestRosterChain(friendRosterRange, {
    beforeSend() { throw new Error('synthetic revoked roster'); },
  }), /revoked roster/);
  assert.deepEqual(receiver.seen.map(({ op }) => op), ['begin', 'finish']);
});

test('invalid roster chains close the mailbox before returning any proof', async t => {
  const [first, second] = friendRosterChain(2);
  for (const [name, body] of [
    ['unexpected response field', { chain: [first, second], unexpected: true }],
    ['no proofs', { chain: [] }],
    ['too many proofs', { chain: friendRosterChain(17) }],
    ['unexpected starting revision', { chain: [second] }],
    ['missing revision', { chain: [first, { ...second, record: { ...second.record, revision: second.record.revision + 1 } }] }],
    ['different root', { chain: [first, { ...second, root: Buffer.alloc(32, 6).toString('base64url') }] }],
    ['legacy roster', { chain: [first, { ...second, version: 1 }] }],
  ]) {
    await t.test(name, async child => {
      const relay = await fixture(child, (input, response, reply) => {
        assert.deepEqual(input, { op: 'getFriendRosterChain', ...friendRosterRange });
        reply(response, 200, body);
        return true;
      }, undefined, { scopes: 2 });
      const mailbox = await relay.open();
      await assert.rejects(mailbox.fetchFriendRequestRosterChain(friendRosterRange), protocol);
      await assert.rejects(mailbox.fetchFriendRequestRosterChain(friendRosterRange), closed);
    });
  }
});

test('the streamed roster chain is capped even when it has a valid shape', async t => {
  const relay = await fixture(t, (input, response) => {
    assert.deepEqual(input, { op: 'getFriendRosterChain', ...friendRosterRange });
    response.writeHead(200, { 'Content-Type': 'application/json' });
    response.write(JSON.stringify({ chain: friendRosterChain(2) }) + ' '.repeat(70_000));
    response.end(' '.repeat(70_000));
    return true;
  }, undefined, { scopes: 2 });
  const mailbox = await relay.open();
  await assert.rejects(mailbox.fetchFriendRequestRosterChain(friendRosterRange), protocol);
  await assert.rejects(mailbox.fetchFriendRequestRosterChain(friendRosterRange), closed);
});

test('friend code issuance sends only the attempt ID on the authenticated connection', async t => {
  const codeId = hexId('9');
  const issued = { friendCode: friendRequest.friendCode, expiresAtMs: friendRequest.expiresAtMs };
  let attempts = 0;
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op !== 'issueFriendCode') return false;
    if (++attempts === 1) reply(response, 403, { error: 'denied' });
    else reply(response, 200, issued);
    return true;
  }, undefined, { scopes: 2 });
  const mailbox = await relay.open();
  await assert.rejects(mailbox.issueFriendCode(hexId('8')), denied);
  await assert.rejects(mailbox.issueFriendCode(codeId, {
    beforeSend() { throw new Error('local guard stopped issuance'); },
  }), /local guard stopped issuance/);
  assert.deepEqual(await mailbox.issueFriendCode(codeId), issued);
  assert.deepEqual(relay.seen.slice(2), [
    { op: 'issueFriendCode', codeId: hexId('8') },
    { op: 'issueFriendCode', codeId },
  ]);
  assert.deepEqual(relay.counts(), { connects: 1, tlsOpened: 1, signingCalls: 1, maxActive: 1 });
});

test('friend code issuance rejects malformed sensitive replies without exposing the code', async t => {
  const issued = { friendCode: friendRequest.friendCode, expiresAtMs: friendRequest.expiresAtMs };
  for (const responseBody of [
    { ...issued, friendCode: 'A'.repeat(42) + 'B' },
    { ...issued, friendCode: issued.friendCode + '=' },
    { ...issued, expiresAtMs: 0 },
    { ...issued, expiresAtMs: Number.MAX_SAFE_INTEGER + 1 },
    { ...issued, codeId: hexId('9') },
  ]) {
    const relay = await fixture(t, (input, response, reply) => {
      if (input.op !== 'issueFriendCode') return false;
      reply(response, 200, responseBody);
      return true;
    }, undefined, { scopes: 2 });
    const mailbox = await relay.open();
    await assert.rejects(mailbox.issueFriendCode(hexId('9')), {
      ...protocol, message: 'Relay mailbox protocol',
    });
    await assert.rejects(mailbox.issueFriendCode(hexId('9')), closed);
  }
});

test('friend code revocation sends only the code ID and accepts an exact acknowledgement', async t => {
  const codeId = hexId('9');
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op !== 'revokeFriendCode') return false;
    if (input.codeId === codeId) reply(response, 200, { ok: true });
    else reply(response, 403, { error: 'denied' });
    return true;
  }, undefined, { scopes: 2 });
  const mailbox = await relay.open();
  await assert.rejects(mailbox.revokeFriendCode(hexId('8')), denied);
  await assert.rejects(mailbox.revokeFriendCode(codeId, {
    beforeSend() { throw new Error('local guard stopped revocation'); },
  }), /local guard stopped revocation/);
  await mailbox.revokeFriendCode(codeId);
  await mailbox.revokeFriendCode(codeId);
  assert.deepEqual(relay.seen.slice(2), [
    { op: 'revokeFriendCode', codeId: hexId('8') },
    { op: 'revokeFriendCode', codeId },
    { op: 'revokeFriendCode', codeId },
  ]);
  assert.deepEqual(relay.counts(), { connects: 1, tlsOpened: 1, signingCalls: 1, maxActive: 1 });
});

test('friend code revocation closes the mailbox on a false or ambiguous acknowledgement', async t => {
  for (const responseBody of [{ ok: false }, { ok: true, codeId: hexId('9') }]) {
    const relay = await fixture(t, (input, response, reply) => {
      if (input.op !== 'revokeFriendCode') return false;
      reply(response, 200, responseBody);
      return true;
    }, undefined, { scopes: 2 });
    const mailbox = await relay.open();
    await assert.rejects(mailbox.revokeFriendCode(hexId('9')), protocol);
    await assert.rejects(mailbox.revokeFriendCode(hexId('9')), closed);
  }
});

test('friend code issue and revoke require each supplied send fence to authorize exactly one handoff', async t => {
  const codeId = hexId('9');
  const issued = { friendCode: friendRequest.friendCode, expiresAtMs: friendRequest.expiresAtMs };
  for (const operation of ['issueFriendCode', 'revokeFriendCode']) {
    await t.test(operation, { timeout: 3000 }, async subtest => {
      const observed = Promise.withResolvers();
      const relay = await fixture(subtest, (input, response, reply) => {
        assert.deepEqual(input, { op: operation, codeId });
        observed.resolve();
        reply(response, 200, operation === 'issueFriendCode' ? issued : { ok: true });
        return true;
      }, undefined, { scopes: 2 });
      const mailbox = await relay.open();
      const run = guard => mailbox[operation](codeId, guard);
      await assert.rejects(run({ beforeSend() {}, withSend() {} }), invalid);
      let retired;
      await assert.rejects(run({ withSend(start) { retired = start; } }), invalid);
      assert.throws(() => retired(), invalid);
      const scope = new AbortController();
      await assert.rejects(run({ signal: scope.signal, withSend(start) { scope.abort(); start(); } }), closed);
      assert.deepEqual(relay.seen.slice(2), []);

      const released = Promise.withResolvers();
      const pending = run({ async withSend(start) {
        start();
        assert.throws(() => start(), invalid);
        await released.promise;
      } });
      try {
        await Promise.race([observed.promise, pending.then(() => assert.fail('response escaped the handoff fence'))]);
        assert.deepEqual(relay.seen.slice(2), [{ op: operation, codeId }]);
      } finally {
        released.resolve();
      }
      assert.deepEqual(await pending, operation === 'issueFriendCode' ? issued : undefined);
    });
  }
});

function ordinaryPreKeyProof() {
  const ecPublic = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 7)]).toString('base64url');
  const pqPublic = Buffer.concat([Buffer.of(8), Buffer.alloc(1568, 7)]).toString('base64url');
  return {
    version: 1, relayId: hexId('1'), generationId: hexId('2'), profileId: hexId('3'),
    deviceId: hexId('4'), rosterHead: hexId('5'), expiresAtMs: 1_800_000_003_000,
    registrationId: 17, signalPublicKey: ecPublic, signedPreKeyId: 3, signedPreKeyPublic: ecPublic,
    signedPreKeySignature: signature, ecPreKeyId: 4, ecPreKeyPublic: ecPublic, pqPreKeyId: 5,
    pqPreKeyPublic: pqPublic, pqPreKeySignature: signature, classification: 'ordinary', signature,
  };
}

const preKeyClaim = {
  recipientId: destination.recipientId, recipientDeviceId: destination.recipientDeviceId,
  requestId: friendRequest.requestId, friendCode: friendRequest.friendCode,
};

function claimedPreKeyProof() {
  return { ...ordinaryPreKeyProof(), profileId: preKeyClaim.recipientId, deviceId: preKeyClaim.recipientDeviceId };
}

test('ordinary prekey claim sends the exact request and permits waiting on the pinned socket', async t => {
  const proof = claimedPreKeyProof();
  let next = null;
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op !== 'claimPreKey') return false;
    reply(response, 200, { proof: next });
    next = proof;
    return true;
  }, undefined, { scopes: 1 });
  const mailbox = await relay.open();
  assert.equal(await mailbox.claimSignalPreKey({ ...preKeyClaim, senderId: hexId('0') }), null);
  assert.deepEqual(await mailbox.claimSignalPreKey(preKeyClaim), proof);
  assert.deepEqual(relay.seen.slice(2), [
    { op: 'claimPreKey', ...preKeyClaim },
    { op: 'claimPreKey', ...preKeyClaim },
  ]);
  assert.deepEqual(relay.counts(), { connects: 1, tlsOpened: 1, signingCalls: 1, maxActive: 1 });
});

test('successor continuation claim is exact requester-only and remains separate from ordinary DM', async t => {
  const proof = claimedPreKeyProof();
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op === 'claimFriendDecisionSuccessorPreKey') reply(response, 200, { proof });
    else if (input.op === 'issueFriendDecisionSuccessorControl') reply(response, 200, { expiresAtMs: input.expiresAtMs });
    else return false;
    return true;
  }, undefined, { scopes: 1, relayStorageHeader: 'persistent', preacceptEventsHeader: '1',
    preacceptControlHeader: '1', decisionHeadHeader: '1' });
  const mailbox = await relay.open();
  const requestId = hexId('7');
  const transfer = { scope: { localProfileId: proof.profileId,
    peerProfileId: relay.expected.profileId, requestId, requestDigest: hexId('8') },
  toDeviceId: proof.deviceId };
  const ack = { version: 1, kind: 'handoff-ack', requestId,
    requestDigest: transfer.scope.requestDigest, intentDigest: hexId('9'), fromEpoch: 1,
    toEpoch: 2, fromDeviceId: hexId('a'), toDeviceId: proof.deviceId,
    predecessor: hexId('b'), issuedAtMs: 1000,
    signature: Buffer.alloc(64, 3).toString('base64url') };
  const input = { requesterId: relay.expected.profileId, requestId,
    decisionTransfer: transfer, decisionAck: ack };
  assert.deepEqual(await mailbox.claimFriendDecisionSuccessorPreKey(input), proof);
  assert.deepEqual(relay.seen.at(-1), { op: 'claimFriendDecisionSuccessorPreKey', ...input });
  const control = { ...input, opaqueBearer: Buffer.alloc(32, 7).toString('base64url'), expiresAtMs: 2000 };
  assert.deepEqual(await mailbox.issueFriendDecisionSuccessorControl(control), { expiresAtMs: 2000 });
  assert.deepEqual(relay.seen.at(-1), { op: 'issueFriendDecisionSuccessorControl', ...control });
  await assert.rejects(mailbox.issueFriendDecisionSuccessorControl({ ...control,
    decisionAck: { ...ack, toDeviceId: hexId('f') } }), invalid);
  await assert.rejects(mailbox.claimFriendDecisionSuccessorPreKey({ ...input,
    decisionAck: { ...ack, toDeviceId: hexId('f') } }), invalid);
  const legacy = await fixture(t, undefined, undefined, { scopes: 1 });
  await assert.rejects((await legacy.open()).claimFriendDecisionSuccessorPreKey(input), denied);
});

test('F7 successor prekey and control require exact signed handoff tuple and qualified header', async t => {
  const proof = claimedPreKeyProof();
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op === 'claimFriendDecisionSuccessorPreKeyV7') reply(response, 200, { proof });
    else if (input.op === 'issueFriendDecisionSuccessorControlV7') {
      reply(response, 200, { expiresAtMs: input.expiresAtMs });
    } else return false;
    return true;
  }, undefined, { scopes: 1, relayStorageHeader: 'persistent', preacceptEventsHeader: '1',
    preacceptControlHeader: '1', decisionHeadHeader: '1', decisionHostHeader: '1',
    decisionV7TransferHeader: '1' });
  const mailbox = await relay.open();
  const requestId = hexId('7');
  const scope = { localProfileId: proof.profileId, peerProfileId: relay.expected.profileId,
    requestId, requestDigest: hexId('8') };
  const decisionGenesis = { version: 2, originProtocol: 7, scope,
    holderDeviceId: hexId('a'), holderDeviceKey: Buffer.alloc(32, 1).toString('base64url'),
    rosterHead: hexId('b'), issuedAtMs: 1800000000000, expiresAtMs: 1800000010000,
    signature: Buffer.alloc(64, 2).toString('base64url') };
  const decisionTransfer = { version: 2, originProtocol: 7, predecessorProtocol: 7,
    scope, fromEpoch: 1, toEpoch: 2, fromDeviceId: hexId('a'), toDeviceId: proof.deviceId,
    toDeviceKey: Buffer.alloc(32, 3).toString('base64url'), rosterHead: hexId('c'),
    predecessor: hexId('d'), issuedAtMs: 1800000000100, expiresAtMs: 1800000010000,
    signature: Buffer.alloc(64, 4).toString('base64url') };
  const decisionAck = { version: 2, originProtocol: 7, predecessorProtocol: 7,
    kind: 'handoff-ack', requestId, requestDigest: scope.requestDigest,
    intentDigest: createHash('sha256').update(JSON.stringify(decisionTransfer)).digest('hex'),
    fromEpoch: 1, toEpoch: 2, fromDeviceId: decisionTransfer.fromDeviceId,
    toDeviceId: proof.deviceId, predecessor: decisionTransfer.predecessor,
    issuedAtMs: 1800000000101, signature: Buffer.alloc(64, 5).toString('base64url') };
  const input = { requesterId: relay.expected.profileId, requestId,
    decisionGenesis, decisionTransfer, decisionAck };
  assert.deepEqual(await mailbox.claimFriendDecisionSuccessorPreKeyV7(input), proof);
  assert.deepEqual(relay.seen.at(-1), { op: 'claimFriendDecisionSuccessorPreKeyV7', ...input });
  const control = { ...input, opaqueBearer: Buffer.alloc(32, 7).toString('base64url'),
    expiresAtMs: 1800000001000 };
  assert.deepEqual(await mailbox.issueFriendDecisionSuccessorControlV7(control),
    { expiresAtMs: control.expiresAtMs });
  assert.deepEqual(relay.seen.at(-1), { op: 'issueFriendDecisionSuccessorControlV7', ...control });
  await assert.rejects(mailbox.claimFriendDecisionSuccessorPreKeyV7({ ...input,
    decisionAck: { ...decisionAck, intentDigest: hexId('f') } }), invalid);
  await assert.rejects(mailbox.issueFriendDecisionSuccessorControlV7({ ...control,
    expiresAtMs: decisionTransfer.expiresAtMs + 1 }), invalid);
  const old = await fixture(t, undefined, undefined, { scopes: 1,
    relayStorageHeader: 'persistent', preacceptEventsHeader: '1',
    preacceptControlHeader: '1', decisionHeadHeader: '1', decisionHostHeader: '1' });
  await assert.rejects((await old.open()).claimFriendDecisionSuccessorPreKeyV7(input), denied);
});

test('ordinary prekey claim can retry after a canonical busy response on the pinned socket', async t => {
  let claims = 0;
  const relay = await fixture(t, (input, response, reply) => {
    assert.equal(input.op, 'claimPreKey');
    if (++claims === 1) reply(response, 503, { error: 'unavailable' });
    else reply(response, 200, { proof: null });
    return true;
  }, undefined, { scopes: 1 });
  const mailbox = await relay.open();
  await assert.rejects(mailbox.claimSignalPreKey(preKeyClaim), busy);
  assert.equal(await mailbox.claimSignalPreKey(preKeyClaim), null);
  assert.deepEqual(relay.seen.slice(2), [relay.seen[2], relay.seen[2]]);
  assert.equal(relay.counts().connects, 1);
});

test('ordinary prekey claim checks authorization and input before sending the bearer', async t => {
  const receivingRelay = await fixture(t, undefined, undefined, { scopes: 2 });
  await assert.rejects((await receivingRelay.open()).claimSignalPreKey(preKeyClaim), denied);
  assert.equal(receivingRelay.seen.length, 2);

  const sendingRelay = await fixture(t, undefined, undefined, { scopes: 1 });
  const mailbox = await sendingRelay.open();
  for (const input of [
    { ...preKeyClaim, recipientId: sendingRelay.expected.profileId },
    { ...preKeyClaim, recipientId: 'invalid' },
    { ...preKeyClaim, recipientDeviceId: 'E'.repeat(64) },
    { ...preKeyClaim, requestId: 'invalid' },
    { ...preKeyClaim, friendCode: preKeyClaim.friendCode + '=' },
  ]) await assert.rejects(mailbox.claimSignalPreKey(input), invalid);
  await assert.rejects(mailbox.claimSignalPreKey(preKeyClaim, { beforeSend: true }), invalid);
  const controller = new AbortController();
  await assert.rejects(mailbox.claimSignalPreKey(preKeyClaim, {
    signal: controller.signal,
    async beforeSend() { controller.abort(); },
  }), closed);
  assert.equal(sendingRelay.seen.length, 2);
});

test('ordinary prekey claim closes the mailbox on an invalid proof or response', async t => {
  const proof = claimedPreKeyProof();
  for (const responseBody of [
    { proof: null, extra: true },
    {},
    ...['relayId', 'generationId', 'profileId', 'deviceId'].map(field => ({
      proof: { ...proof, [field]: hexId('f') },
    })),
    { proof: { ...proof, classification: 'last-resort' } },
    { proof: { ...proof, pqPreKeyPublic: 'A'.repeat(4096) } },
  ]) {
    const relay = await fixture(t, (input, response, reply) => {
      if (input.op !== 'claimPreKey') return false;
      reply(response, 200, responseBody);
      return true;
    }, undefined, { scopes: 1 });
    const mailbox = await relay.open();
    await assert.rejects(mailbox.claimSignalPreKey(preKeyClaim), protocol);
    await assert.rejects(mailbox.claimSignalPreKey(preKeyClaim), closed);
    assert.equal(relay.seen.length, 3);
  }
});

test('ordinary prekey publication uses the pinned recipient session and snapshots the proof before the guard', async t => {
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op !== 'publishPreKey') return false;
    reply(response, 200, { ok: true });
    return true;
  }, undefined, { scopes: 2 });
  const mailbox = await relay.open();
  const proof = ordinaryPreKeyProof();
  const aborted = new AbortController();
  await assert.rejects(mailbox.publishSignalPreKey(proof, {
    signal: aborted.signal,
    async beforeSend() { aborted.abort(); },
  }), closed);
  await assert.rejects(mailbox.publishSignalPreKey(proof, {
    beforeSend() { throw new Error('local guard stopped publication'); },
  }), /local guard stopped publication/);
  await mailbox.publishSignalPreKey(proof, {
    async beforeSend() { proof.ecPreKeyId++; },
  });
  assert.deepEqual(relay.seen.slice(2), [{ op: 'publishPreKey', proof: ordinaryPreKeyProof() }]);
  assert.deepEqual(relay.counts(), { connects: 1, tlsOpened: 1, signingCalls: 1, maxActive: 1 });
});

test('ordinary prekey publication refuses a mismatched scope or claim before sending', async t => {
  const proof = ordinaryPreKeyProof();
  const sender = await fixture(t, undefined, undefined, { scopes: 1 });
  await assert.rejects((await sender.open()).publishSignalPreKey(proof), denied);
  assert.equal(sender.seen.length, 2);

  const recipient = await fixture(t, undefined, undefined, { scopes: 2 });
  const mailbox = await recipient.open();
  for (const field of ['relayId', 'generationId', 'profileId', 'deviceId', 'rosterHead']) {
    await assert.rejects(mailbox.publishSignalPreKey({ ...proof, [field]: hexId('f') }), invalid);
  }
  for (const unexpected of [
    { ...proof, classification: 'last-resort' },
    { ...proof, pqPreKeyPublic: proof.pqPreKeyPublic + 'A' },
    { ...proof, extra: true },
  ]) {
    await assert.rejects(mailbox.publishSignalPreKey(unexpected), invalid);
  }
  await assert.rejects(mailbox.publishSignalPreKey(proof, { beforeSend: true }), invalid);
  assert.equal(recipient.seen.length, 2);
});

test('ordinary prekey publication closes the mailbox on a malformed acknowledgement', async t => {
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op !== 'publishPreKey') return false;
    reply(response, 200, { ok: true, extra: false });
    return true;
  }, undefined, { scopes: 2 });
  const mailbox = await relay.open();
  await assert.rejects(mailbox.publishSignalPreKey(ordinaryPreKeyProof()), protocol);
  await assert.rejects(mailbox.publishSignalPreKey(ordinaryPreKeyProof()), closed);
});

test('pending friend requests use one authenticated connection and follow an empty continuation', async t => {
  const cursor = hexId('b');
  const first = { ...friendReference, expiresAtMs: friendRequest.expiresAtMs };
  const second = { ...first, senderId: hexId('f'), requestId: hexId('0') };
  const pages = new Map([
    [null, { items: [], nextCursor: cursor }],
    [cursor, { items: [first, second], nextCursor: null }],
  ]);
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op !== 'pendingFriend') return false;
    reply(response, 200, pages.get(input.cursor));
    return true;
  }, undefined, { scopes: 2 });
  const mailbox = await relay.open();
  assert.deepEqual(await mailbox.pendingFriendRequests(), pages.get(null));
  assert.deepEqual(await mailbox.pendingFriendRequests(cursor), pages.get(cursor));
  assert.deepEqual(relay.seen.slice(2), [
    { op: 'pendingFriend', cursor: null },
    { op: 'pendingFriend', cursor },
  ]);
  assert.deepEqual(relay.counts(), { connects: 1, tlsOpened: 1, signingCalls: 1, maxActive: 1 });
});

test('pending friend request pages reject malformed items, ordering, and stuck cursors', async t => {
  const cursor = hexId('b');
  const first = { ...friendReference, expiresAtMs: friendRequest.expiresAtMs };
  const second = { ...first, senderId: hexId('f') };
  for (const responseBody of [
    { items: [], nextCursor: cursor },
    { items: [], nextCursor: 'invalid' },
    { items: [], nextCursor: null, extra: true },
    { items: [{ ...first, expiresAtMs: Number.MAX_SAFE_INTEGER + 1 }], nextCursor: null },
    { items: [{ ...first, expiresAtMs: 0 }], nextCursor: null },
    { items: [{ ...first, requestId: 'invalid' }], nextCursor: null },
    { items: [{ ...first, ciphertext: 'YQ==' }], nextCursor: null },
    { items: [first, first], nextCursor: null },
    { items: [second, first], nextCursor: null },
    { items: Array.from({ length: 17 }, (_, index) => ({
      ...first, requestId: index.toString(16).padStart(64, '0'),
    })), nextCursor: null },
  ]) {
    const relay = await fixture(t, (input, response, reply) => {
      if (input.op !== 'pendingFriend') return false;
      reply(response, 200, responseBody);
      return true;
    }, undefined, { scopes: 2 });
    const mailbox = await relay.open();
    await assert.rejects(mailbox.pendingFriendRequests(cursor), protocol);
    await assert.rejects(mailbox.pendingFriendRequests(), closed);
  }
});

test('a friend request acceptance cannot extend expiry or alter the strict response shape', async t => {
  for (const responseBody of [
    { sequence: '1', expiresAtMs: friendRequest.expiresAtMs + 1 },
    { sequence: '0', expiresAtMs: friendRequest.expiresAtMs },
    { sequence: '1', expiresAtMs: friendRequest.expiresAtMs, delivered: true },
  ]) {
    const relay = await fixture(t, (input, response, reply) => {
      if (input.op !== 'submitFriend') return false;
      reply(response, 200, responseBody);
      return true;
    }, undefined, { scopes: 3 });
    const mailbox = await relay.open();
    await assert.rejects(mailbox.submitFriendRequest(friendRequest), protocol);
    await assert.rejects(mailbox.fetchFriendRequest(friendReference), closed);
    assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish', 'submitFriend']);
  }
});

test('only an in-scope submit accepts the canonical temporary response on pinned TLS', async t => {
  for (const [scopes, op, responseBody, expectedError] of [
    [1, 'submitDeviceFriend', { error: 'unavailable' }, busy],
    [8, 'submit', { error: 'unavailable' }, protocol],
    [4, 'submit', { error: 'unavailable', extra: true }, protocol],
  ]) {
    const relay = await fixture(t, (input, response, reply) => {
      assert.equal(input.op, op);
      reply(response, 503, responseBody);
      return true;
    }, undefined, { scopes });
    const mailbox = await relay.open();
    const { profileId, deviceId, rosterHead } = relay.expected;
    const input = { ...friendRequest, senderProof: signalProof(profileId, deviceId, rosterHead),
      recipientDeviceId: destination.recipientDeviceId };
    const submit = () => op === 'submit' ? mailbox.submit(destination) : mailbox.submitDeviceFriendRequest(input);
    await assert.rejects(submit(), expectedError);
    if (expectedError === busy) {
      await assert.rejects(submit(), busy);
      assert.equal(relay.counts().connects, 1);
      assert.deepEqual(relay.seen.slice(2), [relay.seen[2], relay.seen[2]]);
    } else await assert.rejects(submit(), closed);
    mailbox.close();
  }
});

test('authenticated Relay reservations accept temporary drain responses without changing bytes or reopening TLS', async t => {
  const attachment = { requestId: hexId('7'), recipientId: destination.recipientId,
    recipientDeviceId: destination.recipientDeviceId, envelopeId: destination.envelopeId, expiresAtMs: destination.expiresAtMs,
    ciphertextBytes: bytes.length, digest };
  const resolution = { requesterId: destination.recipientId, requestId: friendRequest.requestId,
    expiresAtMs: friendRequest.expiresAtMs, ciphertext: bytes };
  const cases = [
    { op: 'reserveAttachment', method: 'reserveAttachment', input: attachment, scopes: 4 },
    { op: 'reserveAttachmentV2', method: 'reserveAttachmentV2', input: { ...attachment, routeRevision: 1 }, scopes: 4 },
    { op: 'submitWithAttachments', method: 'submitWithAttachments', input: { ...destination, attachmentIds: [hexId('8')] }, scopes: 4 },
    { op: 'submitFriendResolution', method: 'submitFriendResolution', input: resolution, scopes: 2 },
  ];
  for (const { op, method, input, scopes } of cases) {
    const relay = await fixture(t, (wire, response, reply) => {
      assert.equal(wire.op, op);
      reply(response, 503, { error: 'unavailable' });
      return true;
    }, undefined, { scopes }, true, scopes === 2, '1', undefined, undefined, '1');
    const mailbox = await relay.open();
    await assert.rejects(mailbox[method](input), busy);
    await assert.rejects(mailbox[method](input), busy);
    assert.equal(relay.counts().connects, 1);
    assert.deepEqual(relay.seen.slice(2), [relay.seen[2], relay.seen[2]]);
    mailbox.close();
  }
});

test('friend request cancellation during its asynchronous guard sends no bearer or packet', async t => {
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op !== 'fetchFriend') return false;
    reply(response, 200, { ciphertext: bytes.toString('base64'), expiresAtMs: friendRequest.expiresAtMs });
    return true;
  }, undefined, { scopes: 3 });
  const mailbox = await relay.open();
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const controller = new AbortController();
  const pending = mailbox.submitFriendRequest(friendRequest, {
    signal: controller.signal,
    beforeSend() { entered.resolve(); return release.promise; },
  });
  const rejected = assert.rejects(pending, closed);
  await entered.promise;
  controller.abort();
  release.resolve();
  await rejected;
  await assert.rejects(mailbox.fetchFriendRequest(friendReference, { signal: controller.signal }), closed);

  const listEntered = Promise.withResolvers();
  const listRelease = Promise.withResolvers();
  const listController = new AbortController();
  const listing = mailbox.pendingFriendRequests(null, {
    signal: listController.signal,
    beforeSend() { listEntered.resolve(); return listRelease.promise; },
  });
  const listingRejected = assert.rejects(listing, closed);
  await listEntered.promise;
  listController.abort();
  listRelease.resolve();
  await listingRejected;
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
  assert.deepEqual(await mailbox.fetchFriendRequest(friendReference),
    { ciphertext: bytes, expiresAtMs: friendRequest.expiresAtMs });
});

test('a framed denial stays generic and does not prevent a following operation', async t => {
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op !== 'fetch') return false;
    reply(response, 403, { error: 'denied' });
    return true;
  });
  const mailbox = await relay.open();
  await assert.rejects(mailbox.fetch(address), denied);
  assert.equal(await mailbox.acknowledge(address, digest), undefined);
  assert.equal(relay.counts().connects, 1);
  mailbox.close();
});

test('pending friend request listing supports a single guarded receive handoff', async t => {
  const page = { items: [], nextCursor: null };
  const relay = await fixture(t, (input, response, reply) => {
    assert.deepEqual(input, { op: 'pendingFriend', cursor: null });
    reply(response, 200, page);
    return true;
  }, undefined, { scopes: 2 });
  const mailbox = await relay.open();
  let late;
  await assert.rejects(mailbox.pendingFriendRequests(null, { withSend(start) { late = start; } }), invalid);
  assert.throws(() => late(), invalid);
  await assert.rejects(mailbox.pendingFriendRequests(null, { beforeSend() {}, withSend() {} }), invalid);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
  assert.deepEqual(await mailbox.pendingFriendRequests(null, { withSend(start) {
    start();
    assert.throws(() => start(), invalid);
  } }), page);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish', 'pendingFriend']);
});

test('fails closed for redirects, unsolicited response shape, oversized replies and interrupted streams', async t => {
  const scenarios = [
    ['redirect', protocol, (response, reply) => reply(response, 302, {}, { Location: 'https://127.0.0.1:1/' })],
    ['saturation', protocol, (response, reply) => reply(response, 503, { error: 'unavailable' }, { Connection: 'close' })],
    ['remote error detail', protocol, (response, reply) => reply(response, 403, { error: 'unexpected detail' })],
    ['noncanonical base64', protocol, (response, reply) => reply(response, 200, { ciphertext: 'AQI', expiresAtMs: 1 })],
    ['oversized response', protocol, (response, reply) => reply(response, 200, { ciphertext: 'A'.repeat(400_000), expiresAtMs: 1 })],
    ['extra property', protocol, (response, reply) => reply(response, 200, { ciphertext: 'AQ==', expiresAtMs: 1, extra: 1 })],
    ['duplicate property', protocol, response => {
      const body = '{"ciphertext":"AQ==","ciphertext":"Ag==","expiresAtMs":1}';
      response.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': body.length });
      response.end(body);
    }],
    ['truncated response', closed, response => {
      response.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': '500' });
      response.write('{"ciphertext":');
      response.destroy();
    }],
  ];
  for (const [name, error, fault] of scenarios) {
    await t.test(name, async t => {
      const relay = await fixture(t, (_input, response, reply) => { fault(response, reply); return true; });
      const mailbox = await relay.open();
      await assert.rejects(mailbox.fetch(address), error);
      await assert.rejects(mailbox.fetch(address), closed);
      assert.deepEqual(relay.seen.map(input => input.op), ['begin', 'finish', 'fetch']);
      assert.equal(relay.counts().connects, 1);
      assert.equal(relay.counts().tlsOpened, 1);
    });
  }
});

test('invalid local operations send no bytes and cancellation closes the existing socket', async t => {
  const relay = await fixture(t);
  const controller = new AbortController();
  const mailbox = await relay.open({ signal: controller.signal });
  await assert.rejects(mailbox.submit({ ...destination, ciphertext: Buffer.alloc(256 * 1024 + 1) }), invalid);
  await assert.rejects(mailbox.fetch({ ...address, senderDeviceId: 'wrong-device' }), invalid);
  await assert.rejects(mailbox.acknowledge(address, 'wrong-digest'), invalid);
  assert.deepEqual(relay.seen.map(input => input.op), ['begin', 'finish']);
  controller.abort();
  await assert.rejects(mailbox.fetch(address), closed);
  assert.equal(relay.counts().connects, 1);
});

test('the exact raw ciphertext byte ceiling works in both directions', async t => {
  const ceiling = Buffer.alloc(256 * 1024, 0xa5);
  const encoded = ceiling.toString('base64');
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op === 'submit') assert.equal(input.ciphertext === encoded, true);
    if (input.op !== 'fetch') return false;
    reply(response, 200, { ciphertext: encoded, expiresAtMs: destination.expiresAtMs });
    return true;
  });
  const mailbox = await relay.open();
  assert.equal(await mailbox.submit({ ...destination, ciphertext: ceiling }), '9223372036854775807');
  assert.deepEqual(await mailbox.fetch(address), { ciphertext: ceiling, expiresAtMs: destination.expiresAtMs });
  assert.equal(relay.counts().connects, 1);
  mailbox.close();
});

test('substituted begin challenge never reaches the trusted signer', async t => {
  const relay = await fixture(t, () => false, value => ({ ...value, rosterHead: hexId('9') }));
  await assert.rejects(relay.open(), protocol);
  assert.deepEqual(relay.seen.map(input => input.op), ['begin']);
  assert.equal(relay.counts().signingCalls, 0);
  assert.equal(relay.counts().tlsOpened, 1);
});

test('pending mailbox operations are bounded while the peer stalls', { timeout: 3000 }, async t => {
  const reached = Promise.withResolvers();
  const release = Promise.withResolvers();
  const relay = await fixture(t, async input => {
    assert.equal(input.op, 'fetch');
    reached.resolve();
    await release.promise;
    return false;
  });
  const mailbox = await relay.open();
  const queued = Array.from({ length: 8 }, () => mailbox.fetch(address));
  const finished = Promise.all(queued);
  try {
    await reached.promise;
    await assert.rejects(mailbox.fetch(address), { code: 'DM_RELAY_MAILBOX_BUSY' });
    assert.deepEqual(relay.seen.map(input => input.op), ['begin', 'finish', 'fetch']);
  } finally {
    release.resolve();
  }
  assert.equal((await finished).length, 8);
  assert.equal(relay.counts().maxActive, 1);
  assert.equal(relay.counts().connects, 1);
  mailbox.close();
});

test('passes the raw origin to the strict connector and rejects a wrong TLS pin before HTTP', async t => {
  const relay = await fixture(t);
  const fingerprint = hexId('0');
  await assert.rejects(relay.open({ expected: { ...relay.expected, fingerprint } }), closed);
  assert.deepEqual(relay.seen, []);

  const raw = 'https://relay.invalid/./';
  let supplied;
  await assert.rejects(openRelayMailbox({ origin: raw, expected: relay.expected, signChallenge() {
    assert.fail('failed connection must not sign');
  }, openTLS(origin) {
    supplied = origin;
    throw new Error('fixture connector denied dot segment');
  } }), closed);
  assert.equal(supplied, raw);
});

function pendingItem(senderId, senderDeviceId, envelopeId) {
  return { senderId, senderDeviceId, envelopeId, expiresAtMs: destination.expiresAtMs };
}

test('pending discovers sorted references through bounded sparse pages on the authenticated socket', async t => {
  const items = Array.from({ length: 14 }, (_, index) =>
    pendingItem(hexId('a'), hexId('b'), index.toString(16).padStart(64, '0')));
  items.push(pendingItem(hexId('a'), hexId('c'), hexId('0')), pendingItem(hexId('b'), hexId('0'), hexId('0')));
  const firstCursor = hexId('1'), secondCursor = hexId('2');
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op !== 'pending') return false;
    if (input.cursor === null) reply(response, 200, { items, nextCursor: firstCursor });
    else if (input.cursor === firstCursor) reply(response, 200, { items: [], nextCursor: secondCursor });
    else {
      assert.equal(input.cursor, secondCursor);
      reply(response, 200, { items: [], nextCursor: null });
    }
    return true;
  });
  const mailbox = await relay.open();
  const first = await mailbox.pending();
  assert.deepEqual(first, { items, nextCursor: firstCursor });
  const [second, packet] = await Promise.all([mailbox.pending(first.nextCursor), mailbox.fetch(address)]);
  assert.deepEqual(second, { items: [], nextCursor: secondCursor });
  assert.deepEqual(packet, { ciphertext: bytes, expiresAtMs: destination.expiresAtMs });
  assert.deepEqual(await mailbox.pending(second.nextCursor), { items: [], nextCursor: null });
  assert.deepEqual(relay.seen.slice(2), [
    { op: 'pending', cursor: null }, { op: 'pending', cursor: firstCursor },
    { op: 'fetch', ...address }, { op: 'pending', cursor: secondCursor },
  ]);
  assert.deepEqual(relay.counts(), { connects: 1, tlsOpened: 1, signingCalls: 1, maxActive: 1 });
  mailbox.close();
});

test('pending rejects bad request cursors and requires direct receive scope without sending traffic', async t => {
  const relay = await fixture(t, undefined, undefined, { scopes: 4 });
  const mailbox = await relay.open();
  for (const cursor of ['', '1'.repeat(63), hexId('A'), { cursor: null }, 1]) {
    await assert.rejects(mailbox.pending(cursor), invalid);
  }
  await assert.rejects(mailbox.pending(null), denied);
  assert.deepEqual(relay.seen.slice(2), []);
  mailbox.close();
});

test('pending closes the mailbox on malformed pages and repeated cursors', async t => {
  const cursor = hexId('1');
  const first = pendingItem(hexId('a'), hexId('b'), hexId('c'));
  const laterDevice = pendingItem(first.senderId, hexId('c'), hexId('a'));
  const laterEnvelope = pendingItem(first.senderId, first.senderDeviceId, hexId('d'));
  const cases = [
    ['cursor repeats', { items: [], nextCursor: cursor }],
    ['cursor is not canonical', { items: [], nextCursor: hexId('A') }],
    ['missing terminal cursor', { items: [] }],
    ['extra top-level field', { items: [], nextCursor: null, unexpected: true }],
    ['items are not an array', { items: {}, nextCursor: null }],
    ['page exceeds 16 rows', { items: Array.from({ length: 17 }, (_, index) =>
      pendingItem(first.senderId, first.senderDeviceId, index.toString(16).padStart(64, '0'))), nextCursor: null }],
    ['duplicate address', { items: [first, { ...first, expiresAtMs: first.expiresAtMs + 1 }], nextCursor: null }],
    ['device order reversed', { items: [laterDevice, first], nextCursor: null }],
    ['envelope order reversed', { items: [laterEnvelope, first], nextCursor: null }],
    ['invalid sender device', { items: [{ ...first, senderDeviceId: hexId('A') }], nextCursor: null }],
    ['extra row field', { items: [{ ...first, ciphertext: bytes.toString('base64') }], nextCursor: null }],
    ['unsafe expiry', { items: [{ ...first, expiresAtMs: Number.MAX_SAFE_INTEGER + 1 }], nextCursor: null }],
  ];
  for (const [name, page] of cases) {
    await t.test(name, async child => {
      const relay = await fixture(child, (input, response, reply) => {
        assert.deepEqual(input, { op: 'pending', cursor });
        reply(response, 200, page);
        return true;
      });
      const mailbox = await relay.open();
      await assert.rejects(mailbox.pending(cursor), protocol);
      await assert.rejects(mailbox.pending(null), closed);
      assert.equal(relay.seen.length, 3);
    });
  }
});

test('pending refuses a declared page larger than 8192 bytes before receiving its payload', { timeout: 3000 }, async t => {
  const relay = await fixture(t, (input, response) => {
    assert.deepEqual(input, { op: 'pending', cursor: null });
    response.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': 8193 });
    response.flushHeaders();
    return true;
  });
  const mailbox = await relay.open();
  await assert.rejects(mailbox.pending(), protocol);
  await assert.rejects(mailbox.pending(), closed);
});

function signalProof(profileId, deviceId, rosterHead) {
  return {
    version: 1, profileId, deviceId, rosterHead,
    signalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 0x72)]).toString('base64url'),
    signature: Buffer.alloc(64, 0x16).toString('base64url'),
  };
}

test('publishes the exact authenticated local identity and returns only the requested sender proof', async t => {
  const remote = signalProof(address.senderId, address.senderDeviceId, hexId('7'));
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op === 'publishIdentity') reply(response, 200, { ok: true });
    else {
      assert.equal(input.op, 'getIdentity');
      reply(response, 200, { proof: remote });
    }
    return true;
  });
  const mailbox = await relay.open();
  const expected = relay.expected;
  const local = signalProof(expected.profileId, expected.deviceId, expected.rosterHead);
  let late;
  await assert.rejects(mailbox.publishSignalIdentity(local, { withSend(start) { late = start; } }), invalid);
  assert.throws(() => late(), invalid);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
  const publishing = mailbox.publishSignalIdentity(local, { withSend: start => start() });
  local.rosterHead = hexId('0');
  const fetched = mailbox.fetchSignalIdentity(address);
  assert.equal(await publishing, undefined);
  const proof = await fetched;
  assert.deepEqual(proof, remote);
  assert.ok(Object.isFrozen(proof));
  assert.deepEqual(relay.seen.slice(2), [
    { op: 'publishIdentity', rosterHead: expected.rosterHead, signalPublicKey: local.signalPublicKey, signature: local.signature },
    { op: 'getIdentity', ...address },
  ]);
  assert.equal(JSON.stringify(relay.seen).includes(token), false);
  assert.equal(relay.counts().connects, 1);
  mailbox.close();
});

test('Signal identity transport rejects invalid local proofs or missing scopes without sending bytes', async t => {
  const sender = await fixture(t, undefined, undefined, { scopes: 4 });
  const outbound = await sender.open();
  const receiver = await fixture(t, undefined, undefined, { scopes: 8 });
  const inbound = await receiver.open();
  const local = signalProof(sender.expected.profileId, sender.expected.deviceId, sender.expected.rosterHead);
  for (const malformed of [
    null, { ...local, version: '1' }, { ...local, profileId: hexId('7') }, { ...local, deviceId: hexId('7') },
    { ...local, rosterHead: hexId('7') }, { ...local, credential: token }, { ...local, signature: 'A'.repeat(86) + '=' },
    { ...local, signalPublicKey: Buffer.alloc(32).toString('base64url') },
  ]) await assert.rejects(outbound.publishSignalIdentity(malformed), invalid);
  await assert.rejects(outbound.fetchSignalIdentity(address), denied);
  await assert.rejects(inbound.publishSignalIdentity(local), denied);
  await assert.rejects(inbound.fetchSignalIdentity({ ...address, envelopeId: hexId('A') }), invalid);
  assert.deepEqual(sender.seen.slice(2), []);
  assert.deepEqual(receiver.seen.slice(2), []);
  outbound.close();
  inbound.close();
});

test('malformed Signal identity responses close the mailbox without exposing credentials', async t => {
  const proof = signalProof(address.senderId, address.senderDeviceId, hexId('7'));
  for (const [name, response] of [
    ['wrong sender', { proof: { ...proof, profileId: hexId('7') } }],
    ['wrong device', { proof: { ...proof, deviceId: hexId('7') } }],
    ['wrong proof version', { proof: { ...proof, version: 2 } }],
    ['invalid roster head', { proof: { ...proof, rosterHead: hexId('A') } }],
    ['noncanonical signal key', { proof: { ...proof, signalPublicKey: proof.signalPublicKey.replace(/^./, '+') } }],
    ['noncanonical signature', { proof: { ...proof, signature: proof.signature.slice(0, -1) + 'B' } }],
    ['extra proof field', { proof: { ...proof, credential: token } }],
    ['extra wrapper field', { proof, credential: token }],
  ]) {
    await t.test(name, async child => {
      const relay = await fixture(child, (input, replyTo, reply) => {
        assert.deepEqual(input, { op: 'getIdentity', ...address });
        reply(replyTo, 200, response);
        return true;
      });
      const mailbox = await relay.open();
      await assert.rejects(mailbox.fetchSignalIdentity(address), error => {
        assert.equal(error.code, protocol.code);
        assert.equal(error.message.includes(token), false);
        return true;
      });
      await assert.rejects(mailbox.fetchSignalIdentity(address), closed);
      assert.equal(relay.seen.length, 3);
    });
  }
});

test('Signal identity publication requires an exact positive acknowledgement and fetch rejects oversized pages', async t => {
  await t.test('publish acknowledgement', async child => {
    const relay = await fixture(child, (input, response, reply) => {
      assert.equal(input.op, 'publishIdentity');
      reply(response, 200, { ok: true, credential: token });
      return true;
    });
    const mailbox = await relay.open();
    const { profileId, deviceId, rosterHead } = relay.expected;
    await assert.rejects(mailbox.publishSignalIdentity(signalProof(profileId, deviceId, rosterHead)), protocol);
    await assert.rejects(mailbox.fetchSignalIdentity(address), closed);
  });
  await t.test('oversized response', { timeout: 3000 }, async child => {
    const relay = await fixture(child, (input, response) => {
      assert.deepEqual(input, { op: 'getIdentity', ...address });
      response.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': 1025 });
      response.flushHeaders();
      return true;
    });
    const mailbox = await relay.open();
    await assert.rejects(mailbox.fetchSignalIdentity(address), protocol);
  });
});

const transfer = {
  envelopeId: address.envelopeId, senderProfileId: address.senderId, senderDeviceId: address.senderDeviceId,
  recipientProfileId: destination.recipientId, recipientDeviceId: destination.recipientDeviceId,
};
const reverseReference = {
  senderId: transfer.recipientProfileId, senderDeviceId: transfer.recipientDeviceId, envelopeId: transfer.envelopeId,
};
const receiptPacket = Buffer.from([0x80, 0x00, 0x01, 0xfe]);
const receiptDigest = createHash('sha256').update(receiptPacket).digest('hex');
const messageId = hexId('f');
const messageText = 'Loopback device mailbox fixture';
const recipientClaims = { profileId: transfer.recipientProfileId, deviceId: transfer.recipientDeviceId };
const senderClaims = { profileId: transfer.senderProfileId, deviceId: transfer.senderDeviceId };

function deliveryStore(side, events, { discoveredText = false } = {}) {
  let durable = { incoming: null, outgoing: discoveredText ? null : { ciphertext: bytes, receiptDigest: null } };
  return {
    failCommit: false,
    durable: () => durable,
    async transaction(callback, beforeCommit) {
      const staged = { ...durable, outgoing: durable.outgoing && { ...durable.outgoing } };
      const result = await callback({
        getIncoming(target) {
          assert.deepEqual(target, transfer);
          return staged.incoming;
        },
        decryptMessage(target, ciphertext) {
          assert.deepEqual(target, transfer);
          assert.deepEqual(ciphertext, bytes);
          events.push('decrypt message');
          return encodeDMText(transfer, messageId, messageText);
        },
        encryptReceipt(target, plaintext) {
          assert.deepEqual(target, transfer);
          assert.deepEqual(plaintext, encodeDMReceipt(transfer, digest));
          return receiptPacket;
        },
        saveIncoming(target, record) {
          assert.deepEqual(target, transfer);
          staged.incoming = record;
        },
        getOutgoing(target) {
          assert.deepEqual(target, discoveredText ? {
            envelopeId: transfer.envelopeId, senderProfileId: transfer.recipientProfileId, senderDeviceId: transfer.recipientDeviceId,
            recipientProfileId: transfer.senderProfileId, recipientDeviceId: transfer.senderDeviceId,
          } : transfer);
          return staged.outgoing;
        },
        decryptReceipt(target, ciphertext) {
          assert.deepEqual(target, transfer);
          assert.deepEqual(ciphertext, receiptPacket);
          events.push('decrypt receipt');
          return encodeDMReceipt(transfer, digest);
        },
        markDelivered(target, receivedDigest) {
          assert.deepEqual(target, transfer);
          staged.outgoing.receiptDigest = receivedDigest;
        },
      });
      if (this.failCommit) throw new Error('synthetic commit failure');
      this.onBeforeCommit?.();
      beforeCommit?.();
      durable = staged;
      events.push(side + ' commit');
      return result;
    },
  };
}

async function deliveryMailbox(t, claims, onOperation) {
  const relay = await fixture(t, onOperation, value => value, claims);
  const mailbox = await relay.open();
  t.after(() => mailbox.close());
  return { mailbox, requests: () => relay.seen.slice(2) };
}

function reverseSubmission(expiresAtMs) {
  return {
    op: 'submit', recipientId: transfer.senderProfileId, recipientDeviceId: transfer.senderDeviceId,
    envelopeId: transfer.envelopeId, expiresAtMs, ciphertext: receiptPacket.toString('base64'),
  };
}

async function proveFileRecoveryInbox(t, native) {
  const expiresAtMs = Date.now() + 60_000;
  const originalEnvelopeId = hexId('1');
  const request = { originalEnvelopeId, messageId: hexId('2'), manifestDigest: hexId('3'), expiresAtMs };
  const original = {
    senderProfileId: transfer.recipientProfileId, senderDeviceId: transfer.recipientDeviceId,
    recipientProfileId: transfer.senderProfileId, recipientDeviceId: transfer.senderDeviceId,
    envelopeId: originalEnvelopeId,
  };
  let rows = new Map();
  let pending;
  const directory = native && await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-recovery-inbox-'));
  const file = directory && path.join(directory, 'recovery.db');
  const open = (mode = 'open') => new DMTransactionalState(native ? native.open(file, Buffer.alloc(32, 23), mode) : {
    begin() { pending = new Map(rows); },
    commit() { rows = pending; pending = undefined; },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('duplicate fixture state');
      pending.set(key, Buffer.from(value));
    },
    remove(key) { pending.delete(key); },
    close() {},
  }, transfer.recipientProfileId);
  let raw = open('initialize');
  t.after(async () => {
    await raw.close();
    if (native) {
      await fs.unlink(file);
      await fs.rmdir(directory);
    }
  });

  let decryptions = 0;
  let encryptions = 0;
  let suppliedPacket = bytes;
  let pendingRequest = true;
  let enabled = false;
  let established = true;
  let refuseAck = true;
  const published = [];
  const storage = { transaction: (work, beforeCommit) => raw.transaction(tx => work({ ...tx,
    async decryptMessage(target, ciphertext) {
      decryptions++;
      assert.deepEqual(target, transfer);
      assert.deepEqual(ciphertext, bytes);
      await tx.insertState('fixture-ratchet', 'recovery-message', Buffer.of(1));
      return encodeDMFileRecoveryRequest(target, request);
    },
    async encryptReceipt(target, plaintext) {
      encryptions++;
      assert.equal(pendingRequest, false);
      assert.deepEqual(plaintext, encodeDMReceipt(target, digest));
      await tx.insertState('fixture-ratchet', 'recovery-receipt', Buffer.of(1));
      return Buffer.from(receiptPacket);
    },
  }), beforeCommit) };
  const apply = t.mock.fn(async (received, verifyPacket) => {
    verifyPacket();
    assert.deepEqual(received, { address: original, messageId: request.messageId, manifestDigest: request.manifestDigest });
    assert.ok(await raw.transaction(tx => readDMFileRecoveryRecord(tx, transfer)), 'the original request is durable before queueing');
    return { status: pendingRequest ? 'busy' : 'queued' };
  });
  const inbox = await deliveryMailbox(t, { ...recipientClaims, scopes: 8 }, (input, response, reply) => {
    if (input.op === 'pending') {
      reply(response, 200, { items: [{ ...address, expiresAtMs }], nextCursor: null });
      return true;
    }
    if (input.op === 'fetch') {
      reply(response, 200, { ciphertext: suppliedPacket.toString('base64'), expiresAtMs });
      return true;
    }
    if (input.op === 'acknowledge') {
      assert.equal(encryptions, 1);
      assert.ok(published.length, 'receipt publication precedes settlement');
      if (refuseAck) {
        reply(response, 403, { error: 'denied' });
        return true;
      }
    }
    return false;
  });
  const route = await deliveryMailbox(t, { ...recipientClaims, scopes: 4, relayId: hexId('9') }, input => {
    assert.deepEqual(input, reverseSubmission(expiresAtMs));
    published.push(input.ciphertext);
    return false;
  });
  const sweep = () => processRelayInboxPage({ inbox: inbox.mailbox, local: recipientClaims,
    onTextCommitted: () => assert.fail('file recovery is not a timeline message'),
    resolvePeer: () => ({ storage, receiptRoute: route.mailbox, isEstablishedPacket: () => established,
      ...(enabled && { fileRecovery: { apply } }) }),
  });

  assert.equal((await sweep()).failed, 1);
  assert.equal(await raw.transaction(tx => tx.getState('fixture-ratchet', 'recovery-message')), null);
  enabled = true;
  established = false;
  assert.equal((await sweep()).failed, 1);
  assert.equal(await raw.transaction(tx => tx.getState('fixture-ratchet', 'recovery-message')), null);
  assert.equal(apply.mock.callCount(), 0);
  established = true;
  assert.equal((await sweep()).deferred, 1);
  assert.equal(apply.mock.callCount(), 1);
  assert.equal(encryptions, 0);
  assert.equal(published.length, 0);
  assert.equal(inbox.requests().some(input => input.op === 'acknowledge'), false);

  enabled = false;
  assert.equal((await sweep()).failed, 1);
  enabled = true;
  suppliedPacket = Buffer.of(5);
  assert.equal((await sweep()).failed, 1);
  suppliedPacket = bytes;
  established = false;
  assert.equal((await sweep()).failed, 1);
  assert.equal(decryptions, 3, 'reserved address cannot reach the inbound ratchet again');
  assert.equal(apply.mock.callCount(), 1);

  established = true;
  pendingRequest = false;
  assert.equal((await sweep()).deferred, 1);
  assert.equal(apply.mock.callCount(), 2);
  refuseAck = false;
  await raw.close();
  raw = open();
  assert.equal((await sweep()).processed, 1);
  assert.equal(decryptions, 3);
  assert.equal(encryptions, 1);
  assert.equal(apply.mock.callCount(), 2);
  assert.deepEqual(published, [receiptPacket.toString('base64'), receiptPacket.toString('base64')]);
  assert.deepEqual(inbox.requests().at(-1), { op: 'acknowledge', ...address, digest });
}

test('protected inbox opts into file recovery, defers ACK while busy, and reuses a committed receipt', t => proveFileRecoveryInbox(t));
const recoveryStorageAddon = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('native SQLCipher reopens a file recovery receipt and settles the exact envelope over TLS', { skip: !recoveryStorageAddon }, t =>
  proveFileRecoveryInbox(t, require(path.resolve(recoveryStorageAddon))));

test('protected direct delivery commits before reverse submission and settles both directions over loopback TLS', async t => {
  const expiresAtMs = Date.now() + 60_000;
  const events = [];
  const recipient = deliveryStore('recipient', events);
  const sender = deliveryStore('sender', events);
  let submittedReceipt;
  const inbox = await deliveryMailbox(t, { ...recipientClaims, scopes: 8 }, (input, response, reply) => {
    events.push('message ' + input.op);
    if (input.op !== 'fetch') {
      assert.ok(submittedReceipt);
      return false;
    }
    reply(response, 200, { ciphertext: bytes.toString('base64'), expiresAtMs });
    return true;
  });
  const receiptRoute = await deliveryMailbox(t, { ...recipientClaims, scopes: 4, relayId: hexId('9') }, input => {
    assert.deepEqual(recipient.durable().incoming, { messageId, text: messageText, digest, receipt: receiptPacket });
    submittedReceipt = input.ciphertext;
    events.push('receipt ' + input.op);
    return false;
  });
  const senderInbox = await deliveryMailbox(t, { ...senderClaims, scopes: 8, relayId: hexId('9') }, (input, response, reply) => {
    events.push('receipt ' + input.op);
    if (input.op !== 'fetch') {
      assert.equal(sender.durable().outgoing.receiptDigest, receiptDigest);
      return false;
    }
    reply(response, 200, { ciphertext: submittedReceipt, expiresAtMs });
    return true;
  });

  assert.deepEqual(await receiveRelayDMText({
    address: transfer, expiresAtMs, storage: recipient, inbox: inbox.mailbox, receiptRoute: receiptRoute.mailbox,
  }), { duplicate: false });
  assert.deepEqual(await receiveRelayDMReceipt({
    address: transfer, expiresAtMs, storage: sender, inbox: senderInbox.mailbox,
  }), { duplicate: false, relayAcknowledged: true });
  assert.deepEqual(events, [
    'message fetch', 'decrypt message', 'recipient commit', 'receipt submit', 'message acknowledge',
    'receipt fetch', 'decrypt receipt', 'sender commit', 'receipt acknowledge',
  ]);
  assert.deepEqual(inbox.requests(), [{ op: 'fetch', ...address }, { op: 'acknowledge', ...address, digest }]);
  assert.deepEqual(receiptRoute.requests(), [reverseSubmission(expiresAtMs)]);
  assert.deepEqual(senderInbox.requests(), [
    { op: 'fetch', ...reverseReference }, { op: 'acknowledge', ...reverseReference, digest: receiptDigest },
  ]);
});

test('a denied reverse ACK leaves delivery committed and an exact retry settles without decrypting again', async t => {
  const expiresAtMs = Date.now() + 60_000;
  const events = [];
  const storage = deliveryStore('sender', events);
  let refuseAck = true;
  const inbox = await deliveryMailbox(t, { ...senderClaims, scopes: 8 }, (input, response, reply) => {
    if (input.op === 'fetch') {
      reply(response, 200, { ciphertext: receiptPacket.toString('base64'), expiresAtMs });
      return true;
    }
    assert.equal(input.op, 'acknowledge');
    assert.equal(storage.durable().outgoing.receiptDigest, receiptDigest);
    if (!refuseAck) return false;
    reply(response, 403, { error: 'denied' });
    return true;
  });
  const input = { address: transfer, expiresAtMs, storage, inbox: inbox.mailbox };
  assert.deepEqual(await receiveRelayDMReceipt(input), { duplicate: false, relayAcknowledged: false });
  assert.equal(storage.durable().outgoing.receiptDigest, receiptDigest);

  refuseAck = false;
  assert.deepEqual(await receiveRelayDMReceipt(input), { duplicate: true, relayAcknowledged: true });
  assert.deepEqual(events, ['decrypt receipt', 'sender commit', 'sender commit']);
  const exchange = [
    { op: 'fetch', ...reverseReference }, { op: 'acknowledge', ...reverseReference, digest: receiptDigest },
  ];
  assert.deepEqual(inbox.requests(), [...exchange, ...exchange]);
});

test('commit failure sends no receipt or ACK and a rejected receipt upload can retry exact saved bytes', async t => {
  const expiresAtMs = Date.now() + 60_000;
  const events = [];
  const storage = deliveryStore('recipient', events);
  const inbox = await deliveryMailbox(t, { ...recipientClaims, scopes: 8 }, (input, response, reply) => {
    assert.equal(input.op, 'fetch');
    reply(response, 200, { ciphertext: bytes.toString('base64'), expiresAtMs });
    return true;
  });
  let refuseUpload = true;
  const receiptRoute = await deliveryMailbox(t, { ...recipientClaims, scopes: 4 }, (input, response, reply) => {
    if (!refuseUpload) return false;
    assert.equal(input.op, 'submit');
    reply(response, 403, { error: 'denied' });
    return true;
  });
  const input = { address: transfer, expiresAtMs, storage, inbox: inbox.mailbox, receiptRoute: receiptRoute.mailbox };

  storage.failCommit = true;
  await assert.rejects(receiveRelayDMText(input), /synthetic commit failure/);
  assert.equal(storage.durable().incoming, null);
  assert.deepEqual(inbox.requests(), [{ op: 'fetch', ...address }]);
  assert.deepEqual(receiptRoute.requests(), []);

  storage.failCommit = false;
  await assert.rejects(receiveRelayDMText(input), denied);
  assert.deepEqual(storage.durable().incoming.receipt, receiptPacket);
  assert.deepEqual(inbox.requests(), [{ op: 'fetch', ...address }, { op: 'fetch', ...address }]);
  assert.deepEqual(receiptRoute.requests(), [reverseSubmission(expiresAtMs)]);

  refuseUpload = false;
  await retryRelayDMReceipt({ address: transfer, expiresAtMs, storage, receiptRoute: receiptRoute.mailbox });
  assert.deepEqual(events, ['decrypt message', 'decrypt message', 'recipient commit', 'recipient commit']);
  assert.equal(inbox.requests().length, 2);
  assert.deepEqual(receiptRoute.requests(), [reverseSubmission(expiresAtMs), reverseSubmission(expiresAtMs)]);
});

test('missing reverse route leaves the inbox committed and the original mailbox unacknowledged', async t => {
  const expiresAtMs = Date.now() + 60_000;
  const events = [];
  const storage = deliveryStore('recipient', events);
  const inbox = await deliveryMailbox(t, { ...recipientClaims, scopes: 8 }, (input, response, reply) => {
    assert.equal(input.op, 'fetch');
    reply(response, 200, { ciphertext: bytes.toString('base64'), expiresAtMs });
    return true;
  });
  await assert.rejects(receiveRelayDMText({ address: transfer, expiresAtMs, storage, inbox: inbox.mailbox }), denied);
  assert.deepEqual(storage.durable().incoming, { messageId, text: messageText, digest, receipt: receiptPacket });
  assert.deepEqual(events, ['decrypt message', 'recipient commit']);
  assert.deepEqual(inbox.requests(), [{ op: 'fetch', ...address }]);
});

test('delivery refuses an unauthorized mailbox or expired reference before traffic and a mismatched expiry before storage', async t => {
  const expiresAtMs = Date.now() + 60_000;
  const inbox = await deliveryMailbox(t, { ...recipientClaims, scopes: 8 }, (input, response, reply) => {
    assert.equal(input.op, 'fetch');
    reply(response, 200, { ciphertext: bytes.toString('base64'), expiresAtMs });
    return true;
  });
  const receiptRoute = await deliveryMailbox(t, { ...recipientClaims, scopes: 4 });
  const storage = { transaction() { assert.fail('invalid transfer must not touch storage'); } };
  const input = { address: transfer, expiresAtMs, storage, inbox: inbox.mailbox, receiptRoute: receiptRoute.mailbox };

  await assert.rejects(receiveRelayDMText({ ...input, address: { ...transfer, recipientDeviceId: hexId('7') } }));
  await assert.rejects(receiveRelayDMText({ ...input, receiptRoute: inbox.mailbox }));
  await assert.rejects(receiveRelayDMReceipt(input));
  await assert.rejects(receiveRelayDMText({ ...input, expiresAtMs: Date.now() - 1 }), /expired/);
  assert.deepEqual(inbox.requests(), []);
  assert.deepEqual(receiptRoute.requests(), []);

  await assert.rejects(receiveRelayDMText({ ...input, expiresAtMs: expiresAtMs + 1 }), /expiry differs/);
  assert.deepEqual(inbox.requests(), [{ op: 'fetch', ...address }]);
  assert.deepEqual(receiptRoute.requests(), []);
});

test('discovered inbox page skips untrusted references and settles authenticated text and receipts independently', async t => {
  const expiresAtMs = Date.now() + 60_000;
  const cursor = hexId('8');
  const nextCursor = hexId('9');
  const local = recipientClaims;
  const items = ['1', '2', '3', '4', '5', '6', '7'].map(value => ({
    senderId: hexId(value), senderDeviceId: address.senderDeviceId, envelopeId: hexId(value), expiresAtMs,
  }));
  const [unknown, expired, refused, malformed, deferred, text, receipt] = items;
  expired.expiresAtMs = Date.now() - 1;
  const events = [];
  const keyOf = ({ senderId, senderDeviceId, envelopeId }) => ({ senderId, senderDeviceId, envelopeId });
  const peerStores = new Map();

  function makeStore(item, kind) {
    const target = { senderProfileId: item.senderId, senderDeviceId: item.senderDeviceId, envelopeId: item.envelopeId,
      recipientProfileId: local.profileId, recipientDeviceId: local.deviceId };
    const reverse = { senderProfileId: local.profileId, senderDeviceId: local.deviceId, envelopeId: item.envelopeId,
      recipientProfileId: item.senderId, recipientDeviceId: item.senderDeviceId };
    let current = { incoming: null, outgoing: kind === 'receipt' ? { ciphertext: bytes, receiptDigest: null } : null };
    const packet = kind === 'receipt' ? receiptPacket : bytes;
    const id = item.senderId[0];
    const storage = {
      state: () => current,
      async transaction(callback) {
        const staged = { ...current };
        const result = await callback({
          getIncoming(address) { assert.deepEqual(address, target); return staged.incoming; },
          getOutgoing(address) { assert.deepEqual(address, reverse); return staged.outgoing; },
          decryptMessage(address, ciphertext) {
            assert.deepEqual(address, target);
            assert.deepEqual(ciphertext, packet);
            events.push('decrypt ' + id);
            if (kind === 'malformed') return Buffer.from('{');
            if (kind === 'receipt') return encodeDMReceipt(reverse, digest);
            return encodeDMText(target, messageId, messageText);
          },
          encryptReceipt(address, plaintext) {
            assert.deepEqual(address, target);
            assert.deepEqual(plaintext, encodeDMReceipt(target, digest));
            return receiptPacket;
          },
          saveIncoming(address, value) { assert.deepEqual(address, target); staged.incoming = value; },
          markDelivered(address, digest) {
            assert.deepEqual(address, reverse);
            assert.equal(digest, receiptDigest);
            staged.outgoing = { ...staged.outgoing, receiptDigest: digest };
          },
        });
        current = staged;
        events.push('commit ' + id);
        return result;
      },
    };
    peerStores.set(item.senderId, storage);
    return storage;
  }

  const malformedStorage = makeStore(malformed, 'malformed');
  for (const item of [refused, deferred, text]) makeStore(item, 'text');
  const receiptStorage = makeStore(receipt, 'receipt');
  const inbox = await deliveryMailbox(t, { ...local, scopes: 8 }, (input, response, reply) => {
    if (input.op === 'pending') {
      assert.equal(input.cursor, cursor);
      reply(response, 200, { items, nextCursor });
      return true;
    }
    const id = input.senderId[0];
    events.push(input.op + ' ' + id);
    if ((input.op === 'fetch' && input.senderId === refused.senderId)
        || (input.op === 'acknowledge' && input.senderId === deferred.senderId)) {
      reply(response, 403, { error: 'denied' });
      return true;
    }
    if (input.op === 'fetch') {
      const packet = input.senderId === receipt.senderId ? receiptPacket : bytes;
      reply(response, 200, { ciphertext: packet.toString('base64'), expiresAtMs });
      return true;
    }
    return false;
  });
  const route = await deliveryMailbox(t, { ...local, scopes: 4, relayId: hexId('0') }, input => {
    events.push('receipt submit ' + input.recipientId[0]);
    assert.deepEqual(peerStores.get(input.recipientId).state().incoming,
      { messageId, text: messageText, digest, receipt: receiptPacket });
    return false;
  });
  const resolved = [];
  const signal = new AbortController().signal;
  const summary = await processRelayInboxPage({ inbox: inbox.mailbox, local, cursor, signal,
    onTextCommitted() { events.push('text committed'); },
    async resolvePeer(peer, suppliedSignal) {
      assert.equal(suppliedSignal, signal);
      assert.deepEqual(peer, { senderProfileId: peer.senderProfileId, senderDeviceId: address.senderDeviceId,
        recipientProfileId: local.profileId, recipientDeviceId: local.deviceId });
      resolved.push(peer.senderProfileId);
      const storage = peerStores.get(peer.senderProfileId);
      return storage ? { storage, receiptRoute: route.mailbox } : null;
    },
  });
  assert.deepEqual(summary, { processed: 2, deferred: 1, skipped: 2, failed: 2, nextCursor });
  assert.deepEqual(resolved, [unknown, refused, malformed, deferred, text, receipt].map(item => item.senderId));
  assert.deepEqual(inbox.requests(), [
    { op: 'pending', cursor },
    ...[refused, malformed, deferred].map(item => ({ op: 'fetch', ...keyOf(item) })),
    { op: 'acknowledge', ...keyOf(deferred), digest },
    { op: 'fetch', ...keyOf(text) }, { op: 'acknowledge', ...keyOf(text), digest },
    { op: 'fetch', ...keyOf(receipt) }, { op: 'acknowledge', ...keyOf(receipt), digest: receiptDigest },
  ]);
  assert.deepEqual(route.requests(), [deferred, text].map(item => ({
    op: 'submit', recipientId: item.senderId, recipientDeviceId: item.senderDeviceId, envelopeId: item.envelopeId,
    expiresAtMs, ciphertext: receiptPacket.toString('base64'),
  })));
  assert.deepEqual(events, [
    'fetch 3', 'fetch 4', 'decrypt 4', 'fetch 5', 'decrypt 5', 'commit 5', 'text committed', 'receipt submit 5', 'acknowledge 5',
    'fetch 6', 'decrypt 6', 'commit 6', 'text committed', 'receipt submit 6', 'acknowledge 6',
    'fetch 7', 'decrypt 7', 'commit 7', 'acknowledge 7',
  ]);
  assert.equal(malformedStorage.state().incoming, null);
  assert.equal(receiptStorage.state().outgoing.receiptDigest, receiptDigest);
});

test('one inbox page owns its mailbox until cancellation stops before the next fetch', { timeout: 3000 }, async t => {
  const controller = new AbortController();
  const entered = Promise.withResolvers();
  const resolved = Promise.withResolvers();
  const expiresAtMs = Date.now() + 60_000;
  const nextCursor = hexId('8');
  const items = [address, { ...address, envelopeId: hexId('d') }].map(value => ({ ...value, expiresAtMs }));
  const inbox = await deliveryMailbox(t, { ...recipientClaims, scopes: 8 }, (input, response, reply) => {
    if (input.op !== 'pending') return false;
    if (input.cursor === null) reply(response, 200, { items, nextCursor });
    else {
      assert.equal(input.cursor, nextCursor);
      reply(response, 200, { items: [], nextCursor: null });
    }
    return true;
  });
  const outcome = processRelayInboxPage({ inbox: inbox.mailbox, local: recipientClaims, signal: controller.signal,
    resolvePeer(peer, signal) {
      assert.equal(signal, controller.signal);
      assert.deepEqual(peer, { senderProfileId: senderClaims.profileId, senderDeviceId: senderClaims.deviceId,
        recipientProfileId: recipientClaims.profileId, recipientDeviceId: recipientClaims.deviceId });
      entered.resolve();
      return resolved.promise;
    },
  });
  const stopped = assert.rejects(outcome, { name: 'AbortError' });
  await entered.promise;
  await assert.rejects(processRelayInboxPage({ inbox: inbox.mailbox, local: recipientClaims,
    resolvePeer() { assert.fail('overlapping page entered peer resolution'); },
  }), { code: 'DM_RELAY_MAILBOX_BUSY' });
  controller.abort();
  resolved.resolve({ storage: { transaction() { assert.fail('aborted item reached storage'); } } });
  await stopped;
  assert.deepEqual(inbox.requests(), [{ op: 'pending', cursor: null }]);
  assert.deepEqual(await processRelayInboxPage({ inbox: inbox.mailbox, local: recipientClaims, cursor: nextCursor,
    resolvePeer() { assert.fail('empty page entered peer resolution'); },
  }), { processed: 0, deferred: 0, skipped: 0, failed: 0, nextCursor: null });
  assert.deepEqual(inbox.requests().at(-1), { op: 'pending', cursor: nextCursor });
});

test('the page lease is rechecked before fetching even if its abort timer has not fired', async t => {
  const controller = new AbortController();
  const expiresAtMs = Date.now() + 60_000;
  let current = true;
  const inbox = await deliveryMailbox(t, { ...recipientClaims, scopes: 8 }, (input, response, reply) => {
    assert.equal(input.op, 'pending');
    reply(response, 200, { items: [{ ...address, expiresAtMs }], nextCursor: null });
    return true;
  });
  await assert.rejects(processRelayInboxPage({
    inbox: inbox.mailbox, local: recipientClaims, signal: controller.signal,
    mayProceed: () => current,
    async resolvePeer() {
      current = false;
      return { storage: { transaction() { assert.fail('expired item reached storage'); } } };
    },
  }), /lease expired/);
  assert.equal(controller.signal.aborted, false);
  assert.deepEqual(inbox.requests(), [{ op: 'pending', cursor: null }]);
});

test('the discovered packet deadline is checked again immediately before durable inbox commit', async t => {
  let time = Date.now();
  t.mock.method(Date, 'now', () => time);
  const expiresAtMs = time + 60_000;
  const events = [];
  const storage = deliveryStore('recipient', events, { discoveredText: true });
  storage.onBeforeCommit = () => { time = expiresAtMs; };
  const inbox = await deliveryMailbox(t, { ...recipientClaims, scopes: 8 }, (input, response, reply) => {
    if (input.op === 'pending') reply(response, 200, { items: [{ ...address, expiresAtMs }], nextCursor: null });
    else {
      assert.deepEqual(input, { op: 'fetch', ...address });
      reply(response, 200, { ciphertext: bytes.toString('base64'), expiresAtMs });
    }
    return true;
  });
  const receipt = await deliveryMailbox(t, { ...recipientClaims, scopes: 4 });
  assert.deepEqual(await processRelayInboxPage({ inbox: inbox.mailbox, local: recipientClaims,
    resolvePeer: () => ({ storage, receiptRoute: receipt.mailbox }),
  }), { processed: 0, deferred: 0, skipped: 0, failed: 1, nextCursor: null });
  assert.deepEqual(events, ['decrypt message']);
  assert.equal(storage.durable().incoming, null);
  assert.deepEqual(inbox.requests(), [{ op: 'pending', cursor: null }, { op: 'fetch', ...address }]);
  assert.deepEqual(receipt.requests(), []);
});

test('pair revocation or worker lease loss stops the next Relay effect', async t => {
  for (const [phase, loseLease] of [
    ['fetch', false], ['publish', false], ['acknowledge', false], ['publish', true], ['acknowledge', true],
  ]) {
    await t.test(`${loseLease ? 'worker lease' : 'pair'} before ${phase}`, async child => {
      const expiresAtMs = Date.now() + 60_000;
      const storage = deliveryStore('recipient', [], { discoveredText: true });
      const inbox = await deliveryMailbox(child, { ...recipientClaims, scopes: 8 }, (input, response, reply) => {
        if (input.op === 'pending') reply(response, 200, { items: [{ ...address, expiresAtMs }], nextCursor: null });
        else {
          assert.deepEqual(input, { op: 'fetch', ...address });
          reply(response, 200, { ciphertext: bytes.toString('base64'), expiresAtMs });
        }
        return true;
      });
      const receipt = await deliveryMailbox(child, { ...recipientClaims, scopes: 4 });
      let revoked = false;
      let leaseCurrent = true;
      const outcome = processRelayInboxPage({
        inbox: inbox.mailbox, local: recipientClaims, mayProceed: () => leaseCurrent,
        async resolvePeer() {
          return { storage, receiptRoute: receipt.mailbox, async requireCurrent() {
            await Promise.resolve();
            if (phase === 'fetch' || (phase === 'publish' && storage.durable().incoming !== null)
                || (phase === 'acknowledge' && receipt.requests().length > 0)) {
              revoked = true;
              if (loseLease) {
                leaseCurrent = false;
                return;
              }
              throw new Error('synthetic revoked pair');
            }
          } };
        },
      });
      const committed = phase !== 'fetch';
      if (loseLease) await assert.rejects(outcome, /lease expired/);
      else assert.deepEqual(await outcome, {
        processed: 0, deferred: Number(committed), skipped: 0, failed: Number(!committed), nextCursor: null,
      });
      assert.ok(revoked);
      assert.deepEqual(storage.durable().incoming, committed
        ? { messageId, text: messageText, digest, receipt: receiptPacket } : null);
      assert.deepEqual(inbox.requests(), [
        { op: 'pending', cursor: null }, ...(committed ? [{ op: 'fetch', ...address }] : []),
      ]);
      assert.deepEqual(receipt.requests(), phase === 'acknowledge' ? [reverseSubmission(expiresAtMs)] : []);
    });
  }
});

test('an inbox operation aborts an in-flight receipt on a distinct route without acknowledging the original', { timeout: 3000 }, async t => {
  const controller = new AbortController();
  const receiptStarted = Promise.withResolvers();
  const expiresAtMs = Date.now() + 60_000;
  const storage = deliveryStore('recipient', [], { discoveredText: true });
  const inbox = await deliveryMailbox(t, { ...recipientClaims, scopes: 8 }, (input, response, reply) => {
    if (input.op === 'pending') reply(response, 200, { items: [{ ...address, expiresAtMs }], nextCursor: null });
    else {
      assert.equal(input.op, 'fetch');
      reply(response, 200, { ciphertext: bytes.toString('base64'), expiresAtMs });
    }
    return true;
  });
  const receipt = await deliveryMailbox(t, { ...recipientClaims, scopes: 4 }, input => {
    assert.deepEqual(input, reverseSubmission(expiresAtMs));
    receiptStarted.resolve();
    return true;
  });
  let handoffs = 0;
  const result = processRelayInboxPage({ inbox: inbox.mailbox, local: recipientClaims, signal: controller.signal,
    async resolvePeer() {
      return { storage, receiptRoute: receipt.mailbox, async withCurrent(start) {
        handoffs++;
        start();
      } };
    },
  });
  const aborted = assert.rejects(result, { name: 'AbortError' });
  await Promise.race([receiptStarted.promise, aborted]);
  assert.equal(handoffs, 2);
  assert.notEqual(storage.durable().incoming, null);
  controller.abort();
  await aborted;
  assert.deepEqual(inbox.requests(), [{ op: 'pending', cursor: null }, { op: 'fetch', ...address }]);
});

test('worker lease is rechecked when a pair authority check finishes asynchronously', { timeout: 3000 }, async t => {
  const expiresAtMs = Date.now() + 60_000;
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  let leaseCurrent = true;
  const inbox = await deliveryMailbox(t, { ...recipientClaims, scopes: 8 }, (input, response, reply) => {
    assert.equal(input.op, 'pending');
    reply(response, 200, { items: [{ ...address, expiresAtMs }], nextCursor: null });
    return true;
  });
  const outcome = processRelayInboxPage({
    inbox: inbox.mailbox, local: recipientClaims, mayProceed: () => leaseCurrent,
    async resolvePeer() {
      return {
        storage: { transaction() { assert.fail('expired worker entered storage'); } },
        async requireCurrent() {
          entered.resolve();
          await release.promise;
        },
      };
    },
  });
  const rejected = assert.rejects(outcome, /lease expired/);
  await Promise.race([entered.promise, rejected]);
  leaseCurrent = false;
  release.resolve();
  await rejected;
  assert.deepEqual(inbox.requests(), [{ op: 'pending', cursor: null }]);
});

test('the resolver can only fetch an identity proof while the inbox lease remains current', async t => {
  for (const when of ['before request', 'during response']) {
    await t.test(when, async child => {
      const expiresAtMs = Date.now() + 60_000;
      const proof = signalProof(address.senderId, address.senderDeviceId, hexId('7'));
      let current = true;
      let proofRejected = false;
      const inbox = await deliveryMailbox(child, { ...recipientClaims, scopes: 8 }, (input, response, reply) => {
        if (input.op === 'pending') reply(response, 200, { items: [{ ...address, expiresAtMs }], nextCursor: null });
        else {
          assert.deepEqual(input, { op: 'getIdentity', ...address });
          current = false;
          reply(response, 200, { proof });
        }
        return true;
      });
      await assert.rejects(processRelayInboxPage({
        inbox: inbox.mailbox, local: recipientClaims, mayProceed: () => current,
        async resolvePeer(_peer, _signal, fetchProof) {
          if (when === 'before request') current = false;
          await assert.rejects(fetchProof(), /lease expired/);
          proofRejected = true;
          return null;
        },
      }), /lease expired/);
      assert.ok(proofRejected);
      assert.deepEqual(inbox.requests(), [
        { op: 'pending', cursor: null }, ...(when === 'during response' ? [{ op: 'getIdentity', ...address }] : []),
      ]);
    });
  }
});

test('a queued mailbox operation rechecks authority after a preceding request completes', { timeout: 3000 }, async t => {
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  let revoked = false;
  const inbox = await deliveryMailbox(t, { ...recipientClaims, scopes: 8 }, async (input, response, reply) => {
    assert.equal(input.op, 'pending');
    entered.resolve();
    await release.promise;
    reply(response, 200, { items: [], nextCursor: null });
    return true;
  });
  const inFlight = inbox.mailbox.pending();
  try {
    await entered.promise;
    const queued = inbox.mailbox.fetch(address, async () => {
      if (revoked) throw new Error('peer revoked while mailbox request was queued');
    });
    const denied = assert.rejects(queued, /peer revoked while mailbox request was queued/);
    revoked = true;
    release.resolve();
    await inFlight;
    await denied;
    assert.deepEqual(inbox.requests(), [{ op: 'pending', cursor: null }]);
  } finally {
    release.resolve();
  }
});

test('first-contact network handoff starts inside its guard and cannot be started after guard exit', { timeout: 3000 }, async t => {
  const received = Promise.withResolvers();
  const release = Promise.withResolvers();
  const client = await deliveryMailbox(t, { ...recipientClaims, scopes: 1 }, (input, response, reply) => {
    assert.equal(input.op, 'claimPreKey');
    received.resolve();
    reply(response, 200, { proof: null });
    return true;
  });
  const claim = { recipientId: hexId('a'), recipientDeviceId: hexId('b'), requestId: hexId('c'),
    friendCode: Buffer.alloc(32, 4).toString('base64url') };
  let late;
  await assert.rejects(client.mailbox.claimSignalPreKey(claim, { withSend(start) { late = start; } }),
    { code: 'DM_RELAY_MAILBOX_INVALID' });
  assert.throws(() => late(), { code: 'DM_RELAY_MAILBOX_INVALID' });
  assert.deepEqual(client.requests(), []);

  const sending = client.mailbox.claimSignalPreKey(claim, { async withSend(start) {
    start();
    assert.throws(() => start(), { code: 'DM_RELAY_MAILBOX_INVALID' });
    await release.promise;
  } });
  try {
    await Promise.race([received.promise, sending.then(() => assert.fail('reply bypassed the handoff guard'))]);
    assert.equal(client.requests().length, 1);
    release.resolve();
    assert.equal(await sending, null);
  } finally {
    release.resolve();
  }
});

test('fetching first-contact ciphertext starts only in the recipient handoff guard', async t => {
  const ciphertext = Buffer.from('fixture addressed ciphertext');
  const expiresAtMs = Date.now() + 60_000;
  const senderId = hexId('a');
  const requestId = hexId('b');
  const client = await deliveryMailbox(t, { ...recipientClaims, scopes: 2 }, (input, response, reply) => {
    assert.deepEqual(input, { op: 'fetchFriend', senderId, requestId });
    reply(response, 200, { ciphertext: ciphertext.toString('base64'), expiresAtMs });
    return true;
  });
  const target = { senderId, requestId };
  await assert.rejects(client.mailbox.fetchFriendRequest(target, { withSend() { throw new Error('recipient revoked'); } }),
    /recipient revoked/);
  assert.deepEqual(client.requests(), []);
  assert.deepEqual(await client.mailbox.fetchFriendRequest(target, { withSend(start) { start(); } }),
    { ciphertext, expiresAtMs });
});


test('acknowledging a first-contact packet uses only its exact address and lowercase ciphertext digest', async t => {
  const ack = { senderId: senderClaims.profileId, requestId: hexId('b'), digest: hexId('c') };
  const client = await deliveryMailbox(t, { ...recipientClaims, scopes: 2 }, (input, response, reply) => {
    assert.deepEqual(input, { op: 'acknowledgeFriend', ...ack });
    reply(response, 200, { ok: true });
    return true;
  });
  await assert.rejects(client.mailbox.acknowledgeFriendRequest({ ...ack, digest: ack.digest.toUpperCase() }),
    { code: 'DM_RELAY_MAILBOX_INVALID' });
  await assert.rejects(client.mailbox.acknowledgeFriendRequest({ ...ack, senderId: recipientClaims.profileId }),
    { code: 'DM_RELAY_MAILBOX_INVALID' });
  await assert.rejects(client.mailbox.acknowledgeFriendRequest(ack, {
    beforeSend() {}, withSend() {},
  }), { code: 'DM_RELAY_MAILBOX_INVALID' });
  await assert.rejects(client.mailbox.acknowledgeFriendRequest(ack, {
    withSend() { throw new Error('recipient revoked'); },
  }), /recipient revoked/);
  assert.deepEqual(client.requests(), []);
  await client.mailbox.acknowledgeFriendRequest(ack, { withSend(start) { start(); } });
  assert.deepEqual(client.requests(), [{ op: 'acknowledgeFriend', ...ack }]);
});

test('first-contact acknowledgement requires receive scope and an exact successful reply', async t => {
  const ack = { senderId: senderClaims.profileId, requestId: hexId('b'), digest: hexId('c') };
  const wrongScope = await deliveryMailbox(t, { ...recipientClaims, scopes: 1 });
  await assert.rejects(wrongScope.mailbox.acknowledgeFriendRequest(ack), { code: 'DM_RELAY_MAILBOX_DENIED' });
  assert.deepEqual(wrongScope.requests(), []);
  const client = await deliveryMailbox(t, { ...recipientClaims, scopes: 2 }, (input, response, reply) => {
    assert.deepEqual(input, { op: 'acknowledgeFriend', ...ack });
    reply(response, 200, { ok: true, extra: 'untrusted' });
    return true;
  });
  await assert.rejects(client.mailbox.acknowledgeFriendRequest(ack),
    error => error.code === 'DM_RELAY_MAILBOX_PROTOCOL' && !error.message.includes('untrusted'));
});

test('sibling mailbox requires separately guarded request, discovery and acceptance without confirming consent', async t => {
  const attemptId = hexId('a');
  const expiresAtMs = 1_800_000_001_000;
  const target = hexId('f');
  const request = { anchorDigest: hexId('b'), attemptId, siblingDeviceId: target, replaceDigest: '' };
  const notice = { attemptId, ticket: hexId('c'), peerProfileId: hexId('e'), peerDeviceId: target, expiresAtMs };
  const ready = { state: 'ready', digest: hexId('d'), peerProfileId: notice.peerProfileId, peerDeviceId: target,
    challengeExpiresAtMs: expiresAtMs, routeExpiresAtMs: expiresAtMs + 1000 };
  const guard = { withSend: start => start() };
  let prepared = false;
  const relay = await fixture(t, (input, response, reply) => {
    switch (input.op) {
      case 'requestSiblingConsent':
        assert.deepEqual(input, { op: 'requestSiblingConsent', ...request });
        reply(response, 200, prepared ? ready : { state: 'pending', expiresAtMs });
        return true;
      case 'listSiblingConsentRequests':
        assert.deepEqual(input, { op: 'listSiblingConsentRequests' });
        reply(response, 200, { items: [notice] });
        return true;
      case 'acceptSiblingConsent':
        assert.deepEqual(input, { op: 'acceptSiblingConsent', attemptId, ticket: notice.ticket });
        prepared = true;
        reply(response, 200, ready);
        return true;
      default:
        assert.fail('unexpected sibling consent operation');
    }
  }, undefined, {}, true, false, undefined, undefined, undefined, undefined, '1', '1', undefined, '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsSiblingConsent, true);
  await assert.rejects(mailbox.requestSiblingConsent(request), invalid);
  await assert.rejects(mailbox.listSiblingConsentRequests(), invalid);
  await assert.rejects(mailbox.acceptSiblingConsent({ attemptId }, guard), invalid);
  await assert.rejects(mailbox.requestSiblingConsent(request, { withSend() { throw Object.assign(new Error('revoked'), denied); } }), denied);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
  assert.deepEqual(await mailbox.requestSiblingConsent(request, guard), { state: 'pending', expiresAtMs });
  assert.deepEqual(await mailbox.listSiblingConsentRequests(guard), { items: [notice] });
  assert.deepEqual(await mailbox.acceptSiblingConsent({ attemptId, ticket: notice.ticket }, guard), ready);
  assert.deepEqual(await mailbox.requestSiblingConsent(request, guard), ready);
  mailbox.close();
});

test('sibling mailbox refuses missing or duplicate capability and mismatched ready target', async t => {
  const input = { anchorDigest: hexId('a'), attemptId: hexId('b'), siblingDeviceId: hexId('c'), replaceDigest: '' };
  const guard = { withSend: start => start() };
  for (const consent of [undefined, ['1', '1']]) {
    const relay = await fixture(t, () => assert.fail('legacy Relay received a sibling operation'), undefined, {}, true, false,
      undefined, undefined, undefined, undefined, '1', '1', undefined, consent);
    const mailbox = await relay.open();
    assert.equal(mailbox.supportsSiblingConsent, false);
    await assert.rejects(mailbox.requestSiblingConsent(input, guard), denied);
    await assert.rejects(mailbox.listSiblingConsentRequests(guard), denied);
    mailbox.close();
  }
  const relay = await fixture(t, (_input, response, reply) => {
    reply(response, 200, { state: 'ready', digest: hexId('b'), peerProfileId: hexId('e'), peerDeviceId: hexId('f'),
      challengeExpiresAtMs: 1_800_000_001_000, routeExpiresAtMs: 1_800_000_002_000 });
    return true;
  }, undefined, {}, true, false, undefined, undefined, undefined, undefined, '1', '1', undefined, '1');
  const mailbox = await relay.open();
  await assert.rejects(mailbox.requestSiblingConsent(input, guard), protocol);
  await assert.rejects(mailbox.requestSiblingConsent(input, guard), { code: 'DM_RELAY_MAILBOX_CLOSED' });
});

async function alternateReceiverFixture(t, serve, native) {
  const profileId = hexId('3');
  const peerId = hexId('c');
  const peer = generateKeyPairSync('ed25519');
  const peerDeviceKey = peer.publicKey.export({ format: 'jwk' }).x;
  const peerDeviceId = createHash('sha256').update(Buffer.from(peerDeviceKey, 'base64url')).digest('hex');
  const now = 1_800_000_000_000;
  let time = now;
  const notice = { attemptId: hexId('a'), ticket: hexId('b'), peerProfileId: peerId, peerDeviceId, expiresAtMs: now + 1000 };
  const offer = { state: 'ready', digest: hexId('e'), peerProfileId: peerId, peerDeviceId,
    challengeExpiresAtMs: now + 4000, routeExpiresAtMs: now + 5000, localRosterHead: hexId('5'), peerRosterHead: hexId('8') };
  const relay = await fixture(t, (input, response, reply) => serve({ input, response, reply, notice, offer }), undefined,
    { alternateConsentHeader: '1' }, true, false, undefined, undefined, undefined, undefined, '1', '1', undefined, '1', '1', '1');
  const { deviceId: localDeviceId, rosterHead, relayId, generationId, fingerprint: tlsFingerprint } = relay.expected;
  const route = { relayId, generationId, origin: 'https://relay.pawtalk.net', tlsFingerprint };
  const persisted = new Map();
  const directory = native && await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-alt-consent-'));
  const open = mode => native
    ? new DMTransactionalState(native.open(path.join(directory, 'friends.db'), Buffer.alloc(32, 17), mode), profileId)
    : resolutionStorage(t, profileId, false, persisted);
  let storage = open('initialize');
  if (directory) t.after(async () => {
    await storage.close();
    await fs.rm(directory, { recursive: true, force: true });
  });
  async function reopen() {
    await storage.close();
    storage = open('open');
    return storage;
  }
  const controller = new AbortController();
  t.after(() => controller.abort());
  const requireCurrent = () => !controller.signal.aborted;
  const rosterExpiresAtMs = now + 9000;
  const authorities = { grantId: 'test-grant', grantRevision: 1, localRosterHead: rosterHead, peerRosterHead: offer.peerRosterHead };
  const selections = new FriendsRelaySelections({ storage, localProfileId: profileId });
  await selections.select({ localDeviceId, peerProfileId: peerId, route, expectedRevision: 0, requireCurrent });
  const admissions = new FriendsRelayAdmissions({ storage, profileId, clock: () => now });
  const admission = await admissions.save({ result: { origin: route.origin, fingerprint: tlsFingerprint, relayId, generationId,
    grantId: authorities.grantId, profileId, deviceId: localDeviceId, expiresAtMs: rosterExpiresAtMs }, expectedRevision: 0, requireCurrent });
  assert.equal(admission.status, 'saved');
  let friendship = true;
  const identity = { async get() { return { profileId, profileKey: hexId('1') }; } };
  const deviceKey = 'fixture-local-device-key';
  const devices = { async get() { return { profileId, deviceId: localDeviceId, deviceKey }; },
    signRelayChallenge({ challenge, withCurrent }) { return withCurrent(() => ({ nonce: challenge.nonce, signature })); } };
  const localRoster = { deviceKey, rosterHead, expiresAtMs: rosterExpiresAtMs };
  const rosters = { async readStoredProof() { return {}; }, async readCurrentDevice() { return localRoster; },
    useCurrentDevice(_input, work) { return work(localRoster); } };
  const consent = { withTextRoster(input, work) {
    if (input.profileId !== profileId || input.peerId !== peerId || !friendship || !input.requireCurrent()) return null;
    return work({ localDeviceId, route, deviceIds: [peerDeviceId], authority: { ...authorities },
      selectionRevision: 1, pairRevision: 1, friendSinceMs: now - 100, expiresAtMs: rosterExpiresAtMs,
      requireCurrent: () => friendship && input.requireCurrent(), verifyPair: () => friendship && input.requireCurrent() });
  }, authorize({ context, binding, expectedAuthority, requireCurrent, localOnly }) {
    assert.equal(localOnly, true);
    assert.equal(context.peerProfileId, peerId);
    assert.equal(context.peerDeviceId, peerDeviceId);
    assert.deepEqual(expectedAuthority, authorities);
    if (!friendship || !requireCurrent()) return null;
    return { binding, requireCurrent: () => friendship && requireCurrent(), expiresAtMs: rosterExpiresAtMs,
      peerDevice: { peerProfileId: peerId, deviceId: peerDeviceId, deviceKey: peerDeviceKey,
        rosterHead: authorities.peerRosterHead, expiresAtMs: rosterExpiresAtMs } };
  } };
  const api = { PublicKey: { deserialize: key => ({ serialize: () => Buffer.from(key) }) } };
  const options = { identity, devices, rosters, consent, api, clock: () => time, openTLS: relay.options({ origin: route.origin }).openTLS };
  const create = () => createFriendsAlternateConsentReceiver(options);
  const read = (store, namespace) => store.transaction(tx => tx.getState(namespace, [profileId, localDeviceId, peerId].join('.')));
  return { relay, create, sibling: () => createFriendsSiblingConsentReceiver(options), reopen, read, offer, notice, authorities, peer,
    setFriendship(current) { friendship = current; }, setTime(value) { time = value; },
    input: { storage, profileId, peerId, signal: controller.signal, requireCurrent } };
}

test('explicit alternate reception persists only a selected ticket and recovers exactly after a lost response', async t => {
  let attempts = 0;
  let relayNotice = true;
  const f = await alternateReceiverFixture(t, ({ input, response, reply, notice, offer }) => {
    switch (input.op) {
      case 'listSiblingConsentRequests':
        reply(response, 200, { items: [] });
        break;
      case 'listAlternateConsentRequests':
        reply(response, 200, { items: relayNotice ? [notice] : [] });
        break;
      case 'acceptAlternateConsent':
        assert.deepEqual(input, { op: input.op, attemptId: notice.attemptId, ticket: notice.ticket });
        if (attempts++ === 0) {
          relayNotice = false;
          response.destroy();
        } else reply(response, 200, offer);
        break;
      default:
        assert.fail('alternate recipient must not confirm or install a route');
    }
    return true;
  }, recoveryStorageAddon && require(path.resolve(recoveryStorageAddon)));
  const namespace = 'friends-alt-consent-receive';
  const receiver = f.create();
  const sibling = f.sibling();
  assert.deepEqual(Object.keys(receiver), ['list', 'accept', 'readAccepted', 'advance', 'invalidate']);
  const { items: [first] } = await receiver.list(f.input);
  assert.deepEqual(Object.keys(first), ['token', 'peerDeviceId', 'expiresAtMs']);
  assert.equal(first.peerDeviceId, f.notice.peerDeviceId);
  assert.equal(attempts, 0, 'listing cannot authorize or send acceptance');
  assert.equal(await f.read(f.input.storage, namespace), null);
  assert.deepEqual(await sibling.list(f.input), { status: 'ready', items: [] });
  assert.deepEqual(await sibling.accept({ ...f.input, token: first.token }), { status: 'unavailable' });
  assert.deepEqual(await receiver.accept({ ...f.input, token: first.token }), { status: 'retry' });
  const beforeRecovery = JSON.parse((await f.read(f.input.storage, namespace)).toString());
  assert.equal(beforeRecovery.items.length, 1);
  assert.equal(beforeRecovery.items[0].offer, undefined);
  assert.equal(beforeRecovery.items[0].ticket, f.notice.ticket);
  assert.equal(await f.read(f.input.storage, 'friends-sibling-consent-receive'), null);
  receiver.invalidate();
  assert.deepEqual(await receiver.accept({ ...f.input, token: first.token }), { status: 'unavailable' });

  const reopenedInput = { ...f.input, storage: await f.reopen() };
  const reopened = f.create();
  const { items: [recovery] } = await reopened.list(reopenedInput);
  assert.equal(recovery.authorized, true);
  assert.deepEqual(await reopened.accept({ ...reopenedInput, peerId: hexId('1'), token: recovery.token }), { status: 'unavailable' });
  const accepted = await reopened.accept({ ...reopenedInput, token: recovery.token });
  assert.equal(accepted.status, 'ready');
  assert.equal(accepted.digest, f.offer.digest);
  assert.equal(accepted.localRosterHead, f.offer.localRosterHead);
  assert.equal(accepted.peerRosterHead, f.offer.peerRosterHead);
  assert.equal(accepted.scope.authority.peerRosterHead, f.offer.peerRosterHead);
  assert.equal(attempts, 2);

  relayNotice = true;
  assert.deepEqual(await reopened.list(reopenedInput), { status: 'ready', items: [] });
  const requests = f.relay.seen.length;
  const { items: [saved] } = await reopened.readAccepted(reopenedInput);
  assert.deepEqual(saved, accepted);
  assert.equal(f.relay.seen.length, requests, 'protected lookup must not contact Relay');
  f.setFriendship(false);
  assert.deepEqual(await reopened.readAccepted(reopenedInput), { status: 'unavailable' });
  sibling.invalidate();
  reopened.invalidate();
});

test('alternate acceptance rejects changed heads and revocation during a response', async t => {
  let mode = 'other-head';
  let sent = 0;
  const f = await alternateReceiverFixture(t, ({ input, response, reply, notice, offer }) => {
    if (input.op === 'listAlternateConsentRequests') {
      reply(response, 200, { items: [notice] });
    } else {
      assert.deepEqual(input, { op: 'acceptAlternateConsent', attemptId: notice.attemptId, ticket: notice.ticket });
      sent++;
      if (mode === 'revoked') f.setFriendship(false);
      reply(response, 200, { ...offer, peerRosterHead: mode === 'other-head' ? hexId('9') : f.authorities.peerRosterHead });
    }
    return true;
  });
  const receiver = f.create();
  const { items: [first] } = await receiver.list(f.input);
  assert.deepEqual(await receiver.accept({ ...f.input, token: first.token }), { status: 'unavailable' });
  assert.equal(sent, 1);
  assert.deepEqual(await receiver.readAccepted(f.input), { status: 'ready', items: [] });

  const { items: [previous] } = await receiver.list(f.input);
  assert.equal(previous.authorized, true);
  f.authorities.peerRosterHead = hexId('7');
  assert.deepEqual(await receiver.accept({ ...f.input, token: previous.token }), { status: 'unavailable' });
  assert.equal(sent, 1);
  const { items: [fresh] } = await receiver.list(f.input);
  assert.equal(fresh.authorized, undefined);
  mode = 'revoked';
  assert.deepEqual(await receiver.accept({ ...f.input, token: fresh.token }), { status: 'unavailable' });
  assert.equal(sent, 2);
  const record = JSON.parse((await f.read(f.input.storage, 'friends-alt-consent-receive')).toString());
  assert.equal(record.items[0].offer, undefined);
  receiver.invalidate();
});

test('alternate recipient promotes only the exact accepted and dispatched offer after late positive lookup', async t => {
  const { readFriendsDirectRouteFromTransaction, readFriendsTrackedConsentFromTransaction } =
    require('../electron/friends-consent-revocations.cjs');
  const namespace = 'friends-alt-consent-receive';
  const now = 1_800_000_000_000;
  let active = false;
  let confirms = 0;
  let proofs = 0;
  let revision = 2;
  let badProof = true;
  let storage;
  const pin = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 42)]).toString('base64url');
  const f = await alternateReceiverFixture(t, async ({ input, response, reply, notice, offer }) => {
    switch (input.op) {
      case 'listAlternateConsentRequests':
        reply(response, 200, { items: [notice] });
        break;
      case 'acceptAlternateConsent':
        reply(response, 200, offer);
        break;
      case 'confirmAlternateConsent': {
        assert.deepEqual(input, { op: input.op, digest: offer.digest });
        confirms++;
        const committed = JSON.parse((await f.read(storage, namespace)).toString());
        assert.equal(committed.items[0].dispatchAtMs, now);
        const tracked = await storage.transaction(tx => readFriendsTrackedConsentFromTransaction(tx, {
          localProfileId: f.input.profileId, digest: offer.digest, nowMs: now,
        }));
        assert.equal(tracked.offerRequestId, notice.attemptId);
        assert.equal(tracked.peerDeviceId, notice.peerDeviceId);
        response.destroy();
        break;
      }
      case 'lookupDirectConsent':
        assert.deepEqual(input, { op: input.op, digest: offer.digest });
        reply(response, 200, active ? { active: true, sendRevision: revision, receiveRevision: 1, expiresAtMs: offer.routeExpiresAtMs }
          : { active: false });
        break;
      case 'getConsentSignalIdentity': {
        assert.deepEqual(input, { op: input.op, digest: offer.digest });
        proofs++;
        const signer = badProof ? generateKeyPairSync('ed25519').privateKey : f.peer.privateKey;
        const proof = signFriendsSignalIdentityProof({ profileId: notice.peerProfileId, deviceId: notice.peerDeviceId,
          rosterHead: offer.peerRosterHead, signalPublicKey: pin, devicePrivateKey: signer });
        reply(response, 200, { proof });
        break;
      }
      default:
        assert.fail('unexpected alternate recipient effect');
    }
    return true;
  }, recoveryStorageAddon && require(path.resolve(recoveryStorageAddon)));
  storage = f.input.storage;
  const receiver = f.create();
  assert.deepEqual(await receiver.advance(f.input), { committed: 0 });
  const { items: [invitation] } = await receiver.list(f.input);
  const listed = f.relay.seen.length;
  assert.deepEqual(await receiver.advance(f.input), { committed: 0 });
  assert.equal(f.relay.seen.length, listed, 'an unaccepted invitation cannot trigger an effect');
  assert.equal((await receiver.accept({ ...f.input, token: invitation.token })).status, 'ready');
  assert.deepEqual(await receiver.advance(f.input), { committed: 0 });
  assert.equal(confirms, 1);
  receiver.invalidate();

  storage = await f.reopen();
  const input = { ...f.input, storage };
  const reopened = f.create();
  const later = f.offer.challengeExpiresAtMs + 1;
  f.setTime(later);
  active = true;
  const readRoute = () => storage.transaction(tx => readFriendsDirectRouteFromTransaction(tx, {
    localProfileId: input.profileId, digest: f.offer.digest, nowMs: later,
  }));
  assert.deepEqual(await reopened.advance(input), { committed: 0 });
  assert.equal(await readRoute(), null);
  assert.equal(proofs, 0, 'wrong initial route revision cannot fetch the Signal identity or install the route');
  revision = 1;
  assert.deepEqual(await reopened.advance(input), { committed: 0 });
  assert.equal(await readRoute(), null);
  badProof = false;
  assert.deepEqual(await reopened.advance(input), { committed: 1 });
  const route = await readRoute();
  assert.equal(route.direct.pin, pin);
  assert.equal(route.direct.bootstrapRole, 'receiver');
  assert.equal(route.direct.context.requestId, f.notice.attemptId);
  assert.equal(route.peerDeviceId, f.offer.peerDeviceId);
  assert.equal(route.active.sendRevision, 1);
  assert.equal(confirms, 1, 'after cutoff the recipient may look up its dispatched half only');
  assert.equal(proofs, 2);
  const beforeRepeat = f.relay.seen.length;
  assert.deepEqual(await reopened.advance(input), { committed: 0 });
  assert.equal(f.relay.seen.length, beforeRepeat);
  reopened.invalidate();
});

test('alternate recipient skips a fresh expired offer and a revoked dispatched record', async t => {
  const { queueFriendsConsentRevocationsFromTransaction } = require('../electron/friends-consent-revocations.cjs');
  for (const revoke of [false, true]) {
    let confirms = 0;
    const f = await alternateReceiverFixture(t, ({ input, response, reply, notice, offer }) => {
      if (input.op === 'listAlternateConsentRequests') reply(response, 200, { items: [notice] });
      else if (input.op === 'acceptAlternateConsent') reply(response, 200, offer);
      else if (input.op === 'confirmAlternateConsent' && revoke && confirms++ === 0) reply(response, 200, { committed: false });
      else assert.fail('expired or revoked recipient leaked a network effect');
      return true;
    });
    const receiver = f.create();
    const { items: [invitation] } = await receiver.list(f.input);
    assert.equal((await receiver.accept({ ...f.input, token: invitation.token })).status, 'ready');
    if (revoke) {
      assert.deepEqual(await receiver.advance(f.input), { committed: 0 });
      assert.equal(await f.input.storage.transaction(tx => queueFriendsConsentRevocationsFromTransaction(tx, {
        localProfileId: f.input.profileId, peerProfileId: f.input.peerId, nowMs: f.notice.expiresAtMs - 1,
      })), 1);
    }
    f.setTime(f.offer.challengeExpiresAtMs + 1);
    const before = f.relay.seen.length;
    assert.deepEqual(await receiver.advance(f.input), { committed: 0 });
    assert.equal(f.relay.seen.length, before);
    receiver.invalidate();
  }
});

test('alternate roster lookup returns the bounded signed path through its own guarded operation', async t => {
  const [first, next, current] = signedRefreshRosters();
  const request = { digest: hexId('a'), knownRevision: 1, knownHead: first.head };
  const history = { roster: current.proof, chain: [first.proof, next.proof] };
  let responseBody = history;
  const relay = await fixture(t, (input, response, reply) => {
    assert.deepEqual(input, { op: 'getAlternateConsentRoster', ...request });
    reply(response, 200, responseBody);
    return true;
  }, undefined, { alternateConsentHeader: '1', alternateConsentRosterHeader: '1' },
  true, false, undefined, undefined, undefined, undefined, '1', '1', undefined, '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsAlternateConsentRoster, true);
  assert.equal(mailbox.supportsDirectConsentRefreshRoster, false);
  const guard = { withSend: handoff => handoff() };
  await assert.rejects(mailbox.getAlternateConsentRoster(request), invalid);
  await assert.rejects(mailbox.getAlternateConsentRoster({ ...request, knownRevision: -1 }, guard), invalid);
  await assert.rejects(mailbox.getAlternateConsentRoster({ ...request, peerDeviceId: hexId('5') }, guard), invalid);
  await assert.rejects(mailbox.getAlternateConsentRoster(request, {
    withSend() { throw Object.assign(new Error('local fence'), denied); },
  }), denied);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
  const result = await mailbox.getAlternateConsentRoster(request, guard);
  assert.deepEqual(result, history);
  assert.ok(Object.isFrozen(result.chain) && Object.isFrozen(result.roster.record.devices));
  responseBody = { ...history, chain: [next.proof, first.proof] };
  await assert.rejects(mailbox.getAlternateConsentRoster(request, guard), protocol);
  await assert.rejects(mailbox.getAlternateConsentRoster(request, guard), closed);
});

test('alternate invitation lookup has separate capability and guards the exact read-only operation', async t => {
  const request = { anchorDigest: hexId('a'), attemptId: hexId('b'), siblingDeviceId: hexId('c') };
  const offer = { state: 'ready', digest: hexId('d'), peerProfileId: hexId('e'), peerDeviceId: request.siblingDeviceId,
    challengeExpiresAtMs: 300, routeExpiresAtMs: 400, localRosterHead: hexId('5'), peerRosterHead: hexId('f') };
  let result = { state: 'pending', expiresAtMs: 200 };
  const guard = { withSend: handoff => handoff() };
  const make = lookup => fixture(t, (input, response, reply) => {
    assert.deepEqual(input, { op: 'lookupAlternateConsentRequest', ...request });
    reply(response, 200, result);
    return true;
  }, undefined, { alternateConsentHeader: '1', alternateConsentLookupHeader: lookup },
  true, false, undefined, undefined, undefined, undefined, '1', '1', undefined, '1');
  const older = await make(undefined);
  const olderMailbox = await older.open();
  assert.equal(olderMailbox.supportsAlternateConsent, true);
  assert.equal(olderMailbox.supportsAlternateConsentLookup, false);
  await assert.rejects(olderMailbox.lookupAlternateConsentRequest(request, guard), denied);
  assert.deepEqual(older.seen.map(({ op }) => op), ['begin', 'finish']);
  olderMailbox.close();
  const relay = await make('1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsAlternateConsentLookup, true);
  await assert.rejects(mailbox.lookupAlternateConsentRequest(request), invalid);
  await assert.rejects(mailbox.lookupAlternateConsentRequest({ ...request, replaceDigest: offer.digest }, guard), invalid);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
  assert.deepEqual(await mailbox.lookupAlternateConsentRequest(request, guard), result);
  result = offer;
  assert.deepEqual(await mailbox.lookupAlternateConsentRequest(request, guard), offer);
  result = { ...offer, peerDeviceId: hexId('9') };
  await assert.rejects(mailbox.lookupAlternateConsentRequest(request, guard), protocol);
});

test('alternate roster lookup requires explicit capability, alternate consent and both direct scopes', async t => {
  const request = { digest: hexId('a'), knownRevision: 1, knownHead: hexId('b') };
  for (const [roster, alternate, scopes, advertised] of [
    [undefined, '1', 12, false], [['1', '1'], '1', 12, false], ['1', undefined, 12, false],
    ['1', '1', 4, true], ['1', '1', 8, true],
  ]) {
    const relay = await fixture(t, () => assert.fail('ineligible alternate roster request must not reach Relay'), undefined,
      { directConsentRefreshHeader: '1', directConsentRefreshRosterHeader: '1',
        alternateConsentHeader: alternate, alternateConsentRosterHeader: roster, scopes },
      true, false, undefined, undefined, undefined, undefined, '1', '1', undefined, '1');
    const mailbox = await relay.open();
    assert.equal(mailbox.supportsAlternateConsentRoster, advertised);
    await assert.rejects(mailbox.getAlternateConsentRoster(request, { withSend: handoff => handoff() }), denied);
    assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
    mailbox.close();
  }
});

test('alternate consent makes four separate guarded calls and returns both exact roster heads', async t => {
  const attemptId = hexId('a');
  const siblingDeviceId = hexId('b');
  const request = { anchorDigest: hexId('c'), attemptId, siblingDeviceId };
  const accept = { attemptId, ticket: hexId('d') };
  const expiresAtMs = 1_800_000_001_000;
  const ready = { state: 'ready', digest: hexId('e'), peerProfileId: hexId('f'), peerDeviceId: siblingDeviceId,
    challengeExpiresAtMs: expiresAtMs, routeExpiresAtMs: expiresAtMs + 1000, localRosterHead: hexId('5'), peerRosterHead: hexId('8') };
  const invitation = { ...accept, peerProfileId: ready.peerProfileId, peerDeviceId: siblingDeviceId, expiresAtMs };
  const confirm = { digest: ready.digest };
  let accepted = false;
  let confirmations = 0;
  const relay = await fixture(t, (input, response, reply) => {
    switch (input.op) {
      case 'requestAlternateConsent':
        assert.deepEqual(input, { op: 'requestAlternateConsent', ...request });
        reply(response, 200, accepted ? ready : { state: 'pending', expiresAtMs });
        return true;
      case 'listAlternateConsentRequests':
        assert.deepEqual(input, { op: 'listAlternateConsentRequests' });
        reply(response, 200, { items: [invitation] });
        return true;
      case 'acceptAlternateConsent':
        assert.deepEqual(input, { op: 'acceptAlternateConsent', ...accept });
        accepted = true;
        reply(response, 200, ready);
        return true;
      case 'confirmAlternateConsent':
        assert.deepEqual(input, { op: 'confirmAlternateConsent', ...confirm });
        confirmations++;
        reply(response, 200, confirmations < 3 ? { committed: confirmations === 2 } : { committed: 'true' });
        return true;
      default:
        assert.fail('unexpected alternate consent operation');
    }
  }, undefined, { alternateConsentHeader: '1' }, true, false, undefined, undefined, undefined, undefined, '1', '1', undefined, '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsAlternateConsent, true);
  const guard = { withSend: handoff => handoff() };
  const revoked = { withSend() { throw Object.assign(new Error('local fence'), denied); } };
  await assert.rejects(mailbox.requestAlternateConsent(request), invalid);
  await assert.rejects(mailbox.requestAlternateConsent({ ...request, replaceDigest: '' }, guard), invalid);
  await assert.rejects(mailbox.requestAlternateConsent({ ...request, siblingDeviceId: 'bad' }, guard), invalid);
  await assert.rejects(mailbox.requestAlternateConsent(request, revoked), denied);
  await assert.rejects(mailbox.listAlternateConsentRequests(), invalid);
  await assert.rejects(mailbox.acceptAlternateConsent({ attemptId }, guard), invalid);
  await assert.rejects(mailbox.acceptAlternateConsent(accept, revoked), denied);
  await assert.rejects(mailbox.confirmAlternateConsent(confirm), invalid);
  await assert.rejects(mailbox.confirmAlternateConsent({ ...confirm, attemptId }, guard), invalid);
  await assert.rejects(mailbox.confirmAlternateConsent(confirm, revoked), denied);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);

  assert.deepEqual(await mailbox.requestAlternateConsent(request, guard), { state: 'pending', expiresAtMs });
  assert.deepEqual(await mailbox.listAlternateConsentRequests(guard), { items: [invitation] });
  assert.deepEqual(await mailbox.acceptAlternateConsent(accept, guard), ready);
  assert.deepEqual(await mailbox.requestAlternateConsent(request, guard), ready);
  assert.equal(confirmations, 0);
  assert.deepEqual(await mailbox.confirmAlternateConsent(confirm, guard), { committed: false });
  assert.deepEqual(await mailbox.confirmAlternateConsent(confirm, guard), { committed: true });
  await assert.rejects(mailbox.confirmAlternateConsent(confirm, guard), protocol);
  await assert.rejects(mailbox.confirmAlternateConsent(confirm, guard), closed);
});

test('alternate consent requires the dedicated capability with sibling issuance and both direct scopes', async t => {
  const input = { anchorDigest: hexId('a'), attemptId: hexId('b'), siblingDeviceId: hexId('c') };
  for (const [alternate, sibling, issue, scopes, advertised] of [
    [undefined, '1', '1', 12, false], [['1', '1'], '1', '1', 12, false], ['2', '1', '1', 12, false],
    ['1', undefined, '1', 12, false], ['1', '1', undefined, 12, false],
    ['1', '1', '1', 4, true], ['1', '1', '1', 8, true],
  ]) {
    const relay = await fixture(t, () => assert.fail('ineligible alternate operation must not reach Relay'), undefined,
      { alternateConsentHeader: alternate, scopes }, true, false, undefined, undefined, undefined, undefined, '1', issue, undefined, sibling);
    const mailbox = await relay.open();
    assert.equal(mailbox.supportsAlternateConsent, advertised);
    const guard = { withSend: handoff => handoff() };
    await assert.rejects(mailbox.requestAlternateConsent(input, guard), denied);
    await assert.rejects(mailbox.listAlternateConsentRequests(guard), denied);
    await assert.rejects(mailbox.acceptAlternateConsent({ attemptId: input.attemptId, ticket: hexId('d') }, guard), denied);
    await assert.rejects(mailbox.confirmAlternateConsent({ digest: hexId('e') }, guard), denied);
    assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
    mailbox.close();
  }
});

test('alternate ready offers reject substituted target, reused consent or missing roster binding', async t => {
  const request = { anchorDigest: hexId('a'), attemptId: hexId('b'), siblingDeviceId: hexId('c') };
  const ready = { state: 'ready', digest: hexId('e'), peerProfileId: hexId('f'), peerDeviceId: request.siblingDeviceId,
    challengeExpiresAtMs: 1_800_000_001_000, routeExpiresAtMs: 1_800_000_002_000,
    localRosterHead: hexId('5'), peerRosterHead: hexId('8') };
  const { peerRosterHead: _peer, ...missingPeerHead } = ready;
  for (const [method, input, body] of [
    ['requestAlternateConsent', request, { ...ready, digest: request.anchorDigest }],
    ['requestAlternateConsent', request, { ...ready, peerDeviceId: hexId('d') }],
    ['requestAlternateConsent', request, { ...ready, localRosterHead: hexId('9') }],
    ['acceptAlternateConsent', { attemptId: request.attemptId, ticket: hexId('d') }, missingPeerHead],
  ]) {
    const relay = await fixture(t, (received, response, reply) => {
      assert.deepEqual(received, { op: method, ...input });
      reply(response, 200, body);
      return true;
    }, undefined, { alternateConsentHeader: '1' }, true, false, undefined, undefined, undefined, undefined, '1', '1', undefined, '1');
    const mailbox = await relay.open();
    await assert.rejects(mailbox[method](input, { withSend: handoff => handoff() }), protocol);
    mailbox.close();
  }
});

test('candidate consent joins only the exact independently advertised B session and keeps waiting replies opaque', async t => {
  const input = { rendezvousId: hexId('a'), peerProfileId: hexId('b'), peerDeviceId: hexId('c'),
    expiresAtMs: Date.now() + 60_000 };
  const ready = { status: 'ready', digest: hexId('d'), challengeExpiresAtMs: input.expiresAtMs - 1000,
    routeExpiresAtMs: input.expiresAtMs + 1000 };
  const guard = { withSend: start => start() };
  let replyBody = { status: 'waiting' };
  const relay = await fixture(t, (received, response, reply) => {
    assert.deepEqual(received, { op: 'joinRouteCandidateConsent', ...input });
    reply(response, 200, replyBody);
    return true;
  }, undefined, { candidateConsentHeader: '1' }, true, false, undefined, undefined, undefined, undefined, '1', '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsRouteCandidateConsent, true);
  await assert.rejects(mailbox.joinRouteCandidateConsent(input), invalid);
  await assert.rejects(mailbox.joinRouteCandidateConsent({ ...input, expiresAtMs: Date.now() - 1 }, guard), invalid);
  await assert.rejects(mailbox.joinRouteCandidateConsent({ ...input, carrier: hexId('e') }, guard), invalid);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
  assert.deepEqual(await mailbox.joinRouteCandidateConsent(input, guard), { status: 'waiting' });
  replyBody = ready;
  assert.deepEqual(await mailbox.joinRouteCandidateConsent(input, guard), ready);
  replyBody = { status: 'waiting', peerProfileId: input.peerProfileId };
  await assert.rejects(mailbox.joinRouteCandidateConsent(input, guard), protocol);
  mailbox.close();

  for (const [candidateConsentHeader, issue, scopes] of [[undefined, '1', 12], [['1', '1'], '1', 12], ['1', undefined, 12], ['1', '1', 4]]) {
    const older = await fixture(t, () => assert.fail('unsupported candidate join reached Relay'), undefined,
      { candidateConsentHeader, scopes }, true, false, undefined, undefined, undefined, undefined, '1', issue);
    const connection = await older.open();
    await assert.rejects(connection.joinRouteCandidateConsent(input, guard), denied);
    assert.deepEqual(older.seen.map(({ op }) => op), ['begin', 'finish']);
    connection.close();
  }
});

test('consent Signal identity requests transmit only the digest and require the exact roster device', async t => {
  const input = { digest: hexId('a'), peerProfileId: hexId('b'), peerDeviceId: hexId('c'), peerRosterHead: hexId('d') };
  const proof = { version: 1, profileId: input.peerProfileId, deviceId: input.peerDeviceId, rosterHead: input.peerRosterHead,
    signalPublicKey: Buffer.alloc(33, 7).toString('base64url'), signature: Buffer.alloc(64, 8).toString('base64url') };
  const guard = { withSend: start => start() };
  let match = true;
  const relay = await fixture(t, (request, response, reply) => {
    assert.deepEqual(request, { op: 'getConsentSignalIdentity', digest: input.digest });
    reply(response, 200, { proof: { ...proof, rosterHead: match ? proof.rosterHead : hexId('e') } });
    return true;
  }, undefined, {}, true, false, undefined, undefined, undefined, undefined, '1', undefined, undefined, undefined, '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsConsentSignalIdentity, true);
  await assert.rejects(mailbox.fetchConsentSignalIdentity(input), invalid);
  await assert.rejects(mailbox.fetchConsentSignalIdentity({ digest: input.digest }, guard), invalid);
  assert.deepEqual(await mailbox.fetchConsentSignalIdentity(input, guard), proof);
  match = false;
  await assert.rejects(mailbox.fetchConsentSignalIdentity(input, guard), protocol);
  mailbox.close();
  for (const header of [undefined, ['1', '1']]) {
    const older = await fixture(t, () => assert.fail('unsupported Relay received an identity lookup'), undefined, {}, true, false,
      undefined, undefined, undefined, undefined, '1', undefined, undefined, undefined, header);
    const connection = await older.open();
    assert.equal(connection.supportsConsentSignalIdentity, false);
    await assert.rejects(connection.fetchConsentSignalIdentity(input, guard), denied);
    connection.close();
  }
});

test('read capability uses an authenticated scoped publication and a digest-only lookup', async t => {
  const proof = { version: 1, feature: 'friends-read-receipt-v1', relayId: hexId('1'), generationId: hexId('2'),
    profileId: hexId('3'), deviceId: hexId('4'), rosterHead: hexId('5'), issuedAtMs: 1_800_000_000_000, expiresAtMs: 1_800_000_030_000,
    signalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 7)]).toString('base64url'),
    signature: Buffer.alloc(64, 8).toString('base64url') };
  const peer = { ...proof, profileId: hexId('b'), deviceId: hexId('c'), rosterHead: hexId('d') };
  const lookup = { digest: hexId('a') };
  let observed = null;
  const guard = { withSend: handoff => handoff() };
  const relay = await fixture(t, (request, response, reply) => {
    if (request.op === 'publishReadReceiptCapability') {
      assert.deepEqual(request, { op: 'publishReadReceiptCapability', proof });
      reply(response, 200, { ok: true });
    } else {
      assert.deepEqual(request, { op: 'getReadReceiptCapability', ...lookup });
      reply(response, 200, { proof: observed });
    }
    return true;
  }, undefined, { readReceiptCapabilityHeader: '1' }, true, false, undefined, undefined, undefined, undefined, '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsReadReceiptCapability, true);
  await assert.rejects(mailbox.publishReadReceiptCapability({ proof: peer }, guard), invalid);
  await assert.rejects(mailbox.getReadReceiptCapability(lookup), invalid);
  await mailbox.publishReadReceiptCapability({ proof }, guard);
  assert.equal(await mailbox.getReadReceiptCapability(lookup, guard), null);
  observed = peer;
  assert.deepEqual(await mailbox.getReadReceiptCapability(lookup, guard), peer);
  observed = { ...peer, generationId: hexId('e') };
  await assert.rejects(mailbox.getReadReceiptCapability(lookup, guard), protocol);
  mailbox.close();

  for (const header of [undefined, ['1', '1']]) {
    const older = await fixture(t, () => assert.fail('unsupported Relay received a read capability request'), undefined,
      { readReceiptCapabilityHeader: header }, true, false, undefined, undefined, undefined, undefined, '1');
    const connection = await older.open();
    assert.equal(connection.supportsReadReceiptCapability, false);
    await assert.rejects(connection.getReadReceiptCapability(lookup, guard), denied);
    await assert.rejects(connection.publishReadReceiptCapability({ proof }, guard), denied);
    connection.close();
  }
});

test('gallery capability is independent of receipt preferences and uses an exact peer lookup', async t => {
  const proof = { version: 1, feature: 'friends-file-gallery-v4', relayId: hexId('1'), generationId: hexId('2'),
    profileId: hexId('3'), deviceId: hexId('4'), rosterHead: hexId('5'), issuedAtMs: 1_800_000_000_000, expiresAtMs: 1_800_000_030_000,
    signalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 7)]).toString('base64url'),
    signature: Buffer.alloc(64, 8).toString('base64url') };
  const peer = { ...proof, profileId: hexId('b'), deviceId: hexId('c'), rosterHead: hexId('d') };
  const input = { digest: hexId('a'), peerProfileId: peer.profileId, peerDeviceId: peer.deviceId, peerRosterHead: peer.rosterHead };
  const guard = { withSend: start => start() };
  let observed = null;
  const relay = await fixture(t, (request, response, reply) => {
    if (request.op === 'publishFileGalleryCapability') {
      assert.deepEqual(request, { op: 'publishFileGalleryCapability', proof });
      reply(response, 200, { ok: true });
    } else {
      assert.deepEqual(request, { op: 'getFileGalleryCapability', digest: input.digest });
      reply(response, 200, { proof: observed });
    }
    return true;
  }, undefined, { fileGalleryCapabilityHeader: '1' }, true, false, '1', undefined, '1', '1', '1', undefined, undefined, undefined, '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsFileGalleryCapability, true);
  assert.equal(mailbox.supportsReadReceiptCapability, false);
  await assert.rejects(mailbox.publishFileGalleryCapability({ proof: peer }, guard), invalid);
  await assert.rejects(mailbox.getFileGalleryCapability(input), invalid);
  await mailbox.publishFileGalleryCapability({ proof }, guard);
  assert.equal(await mailbox.getFileGalleryCapability(input, guard), null);
  observed = peer;
  assert.deepEqual(await mailbox.getFileGalleryCapability(input, guard), peer);
  await assert.rejects(mailbox.getFileGalleryCapability({ ...input, peerDeviceId: hexId('e') }, guard), protocol);
  mailbox.close();
  const second = await relay.open();
  observed = { ...peer, feature: 'friends-read-receipt-v1' };
  await assert.rejects(second.getFileGalleryCapability(input, guard), protocol);
  second.close();

  for (const [fileGalleryCapabilityHeader, resume] of [[undefined, '1'], [['1', '1'], '1'], ['1', undefined]]) {
    const older = await fixture(t, () => assert.fail('unsupported Relay received a gallery capability request'), undefined,
      { fileGalleryCapabilityHeader }, true, false, '1', undefined, resume, '1', '1', undefined, undefined, undefined, '1');
    const connection = await older.open();
    assert.equal(connection.supportsFileGalleryCapability, false);
    await assert.rejects(connection.getFileGalleryCapability(input, guard), denied);
    connection.close();
  }
});

test('consent prekey claim keeps an empty pool inert and checks the authenticated target', async t => {
  const input = { digest: hexId('a'), attemptId: hexId('b'), peerProfileId: hexId('c'), peerDeviceId: hexId('d'),
    peerRosterHead: hexId('e') };
  const proof = { ...ordinaryPreKeyProof(), profileId: input.peerProfileId, deviceId: input.peerDeviceId,
    rosterHead: input.peerRosterHead };
  const guard = { withSend: start => start() };
  let publication = null;
  const relay = await fixture(t, (request, response, reply) => {
    assert.deepEqual(request, { op: 'claimConsentPreKey', digest: input.digest, attemptId: input.attemptId });
    reply(response, 200, { proof: publication });
    return true;
  }, undefined, {}, true, false, undefined, undefined, undefined, undefined, '1', undefined, undefined, undefined, '1', '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsConsentPreKey, true);
  await assert.rejects(mailbox.claimConsentSignalPreKey(input), invalid);
  assert.equal(await mailbox.claimConsentSignalPreKey(input, guard), null);
  publication = proof;
  assert.deepEqual(await mailbox.claimConsentSignalPreKey(input, guard), proof);
  publication = { ...proof, deviceId: hexId('f') };
  await assert.rejects(mailbox.claimConsentSignalPreKey(input, guard), protocol);
  mailbox.close();
});

test('temporary consent prekey expiry preserves the legacy body and cannot be combined with a proof', async t => {
  const input = { digest: hexId('a'), attemptId: hexId('b'), peerProfileId: hexId('c'), peerDeviceId: hexId('d'),
    peerRosterHead: hexId('e') };
  const guard = { withSend: start => start() };
  let header;
  let proof = null;
  const relay = await fixture(t, (request, response, reply) => {
    assert.deepEqual(request, { op: 'claimConsentPreKey', digest: input.digest, attemptId: input.attemptId });
    if (header !== undefined) response.setHeader('PawTalk-Consent-PreKey-Expired', header);
    reply(response, 200, { proof });
    return true;
  }, undefined, { relayStorageHeader: 'volatile', temporarySiblingRosterHeader: '1' },
  true, false, undefined, undefined, undefined, undefined, '1', '1', undefined, '1', '1', '1');
  const mailbox = await relay.open();
  assert.equal(await mailbox.claimConsentSignalPreKey(input, guard, true), null, 'older and empty pools keep waiting');
  header = '1';
  assert.equal(await mailbox.claimConsentSignalPreKey(input, guard), null, 'legacy consumers ignore the expiry advisory');
  assert.deepEqual(await mailbox.claimConsentSignalPreKey(input, guard, true), { status: 'claim-expired' });
  header = ['1', '1'];
  await assert.rejects(mailbox.claimConsentSignalPreKey(input, guard, true), protocol);
  mailbox.close();
  header = '1';
  proof = { ...ordinaryPreKeyProof(), profileId: input.peerProfileId, deviceId: input.peerDeviceId, rosterHead: input.peerRosterHead };
  const replacement = await relay.open();
  await assert.rejects(replacement.claimConsentSignalPreKey(input, guard, true), protocol);
  replacement.close();
});

test('receipt recovery requires an advertised capability and uses bounded canonical ciphertext', async t => {
  const digest = hexId('a');
  const ciphertext = Buffer.from([2, 255]);
  const serialized = ciphertext.toString('base64');
  const guard = { withSend: start => start() };
  let responseCiphertext = null;
  const relay = await fixture(t, (request, response, reply) => {
    if (request.op === 'publishConsentReceipt') {
      assert.deepEqual(request, { op: 'publishConsentReceipt', digest, ciphertext: serialized });
      reply(response, 200, { ok: true });
    } else {
      assert.deepEqual(request, { op: 'getConsentReceipt', digest });
      reply(response, 200, { ciphertext: responseCiphertext });
    }
    return true;
  }, undefined, {}, true, false, undefined, undefined, undefined, undefined, '1', '1', undefined, '1', '1', '1', '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsConsentReceiptRecovery, true);
  await assert.rejects(mailbox.publishConsentReceipt({ digest, ciphertext: Buffer.alloc(1025) }, guard), invalid);
  await assert.rejects(mailbox.getConsentReceipt({ digest }), invalid);
  await mailbox.publishConsentReceipt({ digest, ciphertext }, guard);
  assert.equal(await mailbox.getConsentReceipt({ digest }, guard), null);
  responseCiphertext = serialized;
  assert.deepEqual(await mailbox.getConsentReceipt({ digest }, guard), ciphertext);
  responseCiphertext = serialized.replace(/=+$/, '');
  await assert.rejects(mailbox.getConsentReceipt({ digest }, guard), protocol);
  mailbox.close();

  for (const [prekey, receipt] of [['1', ['1', '1']], [undefined, '1']]) {
    const older = await fixture(t, () => assert.fail('unsupported Relay received a receipt lookup'), undefined, {}, true, false,
      undefined, undefined, undefined, undefined, '1', '1', undefined, '1', '1', prekey, receipt);
    const connection = await older.open();
    assert.equal(connection.supportsConsentReceiptRecovery, false);
    await assert.rejects(connection.getConsentReceipt({ digest }, guard), denied);
    connection.close();
  }
});

test('refreshed receipt sends only the current consent and original anchor through the local guard', async t => {
  const input = { digest: hexId('a'), anchorDigest: hexId('b') };
  const ciphertext = Buffer.from([2, 255]);
  const guard = { withSend: handoff => handoff() };
  let replyBody = { ciphertext: null };
  const relay = await fixture(t, (received, response, reply) => {
    assert.deepEqual(received, { op: 'getRefreshedConsentReceipt', ...input });
    reply(response, 200, replyBody);
    return true;
  }, undefined, { directConsentRefreshHeader: '1', refreshedConsentReceiptHeader: '1' }, true, false,
  undefined, undefined, undefined, undefined, '1', '1', undefined, '1', '1', '1', '1');
  const mailbox = await relay.open();
  assert.equal(mailbox.supportsRefreshedConsentReceipt, true);
  await assert.rejects(mailbox.getRefreshedConsentReceipt(input), invalid);
  await assert.rejects(mailbox.getRefreshedConsentReceipt({ digest: input.digest }, guard), invalid);
  await assert.rejects(mailbox.getRefreshedConsentReceipt({ ...input, anchorDigest: input.digest }, guard), invalid);
  await assert.rejects(mailbox.getRefreshedConsentReceipt({ ...input, anchorDigest: 'bad' }, guard), invalid);
  await assert.rejects(mailbox.getRefreshedConsentReceipt({ ...input, peerDeviceId: hexId('c') }, guard), invalid);
  await assert.rejects(mailbox.getRefreshedConsentReceipt(input, {
    withSend() { throw Object.assign(new Error('local fence'), denied); },
  }), denied);
  assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);

  assert.equal(await mailbox.getRefreshedConsentReceipt(input, guard), null);
  replyBody = { ciphertext: ciphertext.toString('base64') };
  assert.deepEqual(await mailbox.getRefreshedConsentReceipt(input, guard), ciphertext);
  replyBody = { ciphertext: replyBody.ciphertext.replace(/=+$/, '') };
  await assert.rejects(mailbox.getRefreshedConsentReceipt(input, guard), protocol);
  await assert.rejects(mailbox.getRefreshedConsentReceipt(input, guard), { code: 'DM_RELAY_MAILBOX_CLOSED' });
});

test('refreshed receipt requires explicit capability with both base capabilities and both direct scopes', async t => {
  const input = { digest: hexId('a'), anchorDigest: hexId('b') };
  for (const [refreshed, refresh, receipt, scopes, advertised] of [
    [undefined, '1', '1', 12, false], [['1', '1'], '1', '1', 12, false], ['2', '1', '1', 12, false],
    ['1', undefined, '1', 12, false], ['1', '1', undefined, 12, false],
    ['1', '1', '1', 4, true], ['1', '1', '1', 8, true],
  ]) {
    const relay = await fixture(t, () => assert.fail('ineligible lookup must not reach Relay'), undefined,
      { directConsentRefreshHeader: refresh, refreshedConsentReceiptHeader: refreshed, scopes }, true, false,
      undefined, undefined, undefined, undefined, '1', '1', undefined, '1', '1', '1', receipt);
    const mailbox = await relay.open();
    assert.equal(mailbox.supportsRefreshedConsentReceipt, advertised);
    await assert.rejects(mailbox.getRefreshedConsentReceipt(input, { withSend: handoff => handoff() }), denied);
    assert.deepEqual(relay.seen.map(({ op }) => op), ['begin', 'finish']);
    mailbox.close();
  }
});
