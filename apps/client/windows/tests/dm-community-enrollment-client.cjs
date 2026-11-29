'use strict';

const assert = require('node:assert/strict');
const https = require('node:https');
const { mkdirSync, readFileSync } = require('node:fs');
const { join } = require('node:path');
const { CredentialStore } = require('../electron/credentials.cjs');
const { MembershipClient } = require('../electron/membership-client.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { FriendsRelayAdmissions } = require('../electron/friends-relay-admissions.cjs');
const { assertRelayTLSPin } = require('../electron/dm-relay-connection.cjs');
const { membershipTransport } = require('../electron/membership-transport.cjs');
const { enrollCurrentFriendsDevice } = require('../electron/friends-native-enrollment.cjs');
const { publishCurrentFriendsRoster } = require('../electron/friends-native-roster-publication.cjs');
const { fixtureProtector, fixtureAdmissionStorage, fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');

// The approved DNS origin is mapped to the test listener only. The Client
// still sees a real TLS peer and asserts the exact pin before sending bytes.
function pinnedFixtureFetcher(openTLS, approvedOrigin, loseCommit) {
  return async (value, options) => {
    const url = new URL(value);
    assert.equal(url.origin, approvedOrigin);
    assert.equal(options.redirect, 'error');
    const { signal, pawtalkTLSFingerprint: fingerprint, method, body } = options;
    const { socket } = await openTLS(url.origin, fingerprint, { signal });
    const agent = new https.Agent({ keepAlive: false });
    agent.createConnection = () => socket;
    try {
      assertRelayTLSPin(socket, fingerprint);
      const headers = { ...options.headers, ...(body !== undefined && { 'Content-Length': Buffer.byteLength(body) }) };
      const result = await new Promise((resolve, reject) => {
        const request = https.request(url, { agent, method, headers, signal }, response => {
          assert.equal(response.socket, socket);
          const chunks = [];
          let length = 0;
          response.on('data', chunk => {
            length += chunk.length;
            if (length > 16 * 1024) request.destroy(new Error('Fixture response too large'));
            else chunks.push(chunk);
          });
          response.once('error', reject);
          response.once('end', () => resolve(new Response(Buffer.concat(chunks), {
            status: response.statusCode, headers: response.headers,
          })));
        });
        request.once('error', reject);
        request.end(body);
      });
      if (loseCommit && url.pathname === '/api/v3/relay/enrollment/commit' && result.ok) {
        await result.body.cancel();
        throw Object.assign(new Error('Fixture lost committed enrollment response'), { code: 'ECONNRESET' });
      }
      return result;
    } finally {
      agent.destroy();
      socket.destroy();
    }
  };
}

async function main(input, electron) {
  const key = Buffer.from(input.fixtureKey, 'base64');
  const approvedOrigin = 'https://relay.pawtalk.net:' + new URL(input.origin).port;
  const signal = AbortSignal.timeout(12_000);
  const clock = () => input.nowMs;
  const requireCurrent = () => !signal.aborted;
  const trust = { serverId: input.serverId, cutoverDigest: input.cutoverDigest, anchorDigest: input.anchorDigest,
    ownerProfileId: input.ownerProfileId, ownerDeviceId: input.ownerDeviceId };
  try {
    const credentials = new CredentialStore(input.directory, fixtureProtector(key));
    const identity = new FriendsIdentity(credentials);
    const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
    const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
    if (input.mode === 'lost') {
      await credentials.save('pawtalk:identity:v2', JSON.stringify({ root: input.communityRoot, device: input.communityDevice }));
      await credentials.save('pawtalk:memberships:v2',
        JSON.stringify([{ serverId: input.serverId, address: approvedOrigin, name: 'Synthetic Community' }]));
      await credentials.save('pawtalk:protected-runtime:v1:' + input.serverId, JSON.stringify(trust));
      const root = await identity.create();
      const initialized = await identity.initializeLocalRoster({
        expectedProfileId: root.profileId, devices, rosters, clock, requireCurrent,
        expiresAtMs: clock() + 45_000, writerValidUntilMs: clock() + 60_000,
      });
      assert.equal(initialized.status, 'ready');
    }
    const { profileId } = await identity.get();
    const { deviceId } = await devices.get(profileId);
    // Match production's exact certificate pin for the self-signed Relay.
    // Chromium enrollment uses its own independently pinned transport.
    const connectTLS = fixtureTLS(input, approvedOrigin, input.fingerprint, { pinOnly: Boolean(electron) });
    const openTLS = async (...args) => {
      try {
        return await connectTLS(...args);
      } catch (error) {
        console.error('Fixture TLS handshake failed', error);
        throw error;
      }
    };
    const membership = new MembershipClient({
      credentials,
      fetcher: electron ? membershipTransport(electron.session, (...args) => electron.net.fetch(...args))
        : pinnedFixtureFetcher(openTLS, approvedOrigin, input.mode === 'lost'),
      verify: async address => { assert.equal(address, approvedOrigin); return input.fingerprint; },
      trust: async address => { assert.equal(address, approvedOrigin); },
    });
    const route = { origin: approvedOrigin, relayId: input.relayId, generationId: input.generationId, tlsFingerprint: input.fingerprint };
    const withCurrentCommunity = work => membership.withCurrentFriendsRelayCommunity({
      route, serverId: input.serverId, cutoverDigest: trust.cutoverDigest, anchorDigest: trust.anchorDigest,
    }, work);
    const connection = await membership.openFriendsRelayCommunity({
      route, serverId: input.serverId, clock, signal, requireCurrent, withSend: withCurrentCommunity,
    });
    assert.equal(connection?.policyTrust.anchorDigest, trust.anchorDigest);
    const admissions = new FriendsRelayAdmissions({ storage: fixtureAdmissionStorage(credentials), profileId, clock });
    const deps = { identity, devices, rosters, admissions, profileId, route, clock, signal, requireCurrent, withCurrentCommunity };
    const policy = await membership.readFriendsRelayEnrollmentPolicy({
      connection, route, clock, signal, requireCurrent, withSend: withCurrentCommunity,
    });
    assert.deepEqual(policy, { maxIntentMs: 5000, maxGrantMs: 60_000 });
    const enroll = () => enrollCurrentFriendsDevice({ ...deps, ...policy, membership, connection });
    if (input.mode === 'lost') {
      await assert.rejects(enroll(), { code: 'ECONNRESET' });
      assert.equal((await admissions.read({ relayId: route.relayId, deviceId })).result, null);
      process.stdout.write(JSON.stringify({ profileId, deviceId }));
      return;
    }
    const grant = await enroll();
    assert.equal(grant.reused, true);
    assert.deepEqual((await admissions.read({ relayId: route.relayId, deviceId })).result, {
      origin: route.origin, relayId: route.relayId, generationId: route.generationId,
      fingerprint: route.tlsFingerprint, grantId: grant.grantId,
      profileId, deviceId, expiresAtMs: grant.expiresAtMs,
    });
    const publication = await publishCurrentFriendsRoster({ ...deps, openTLS });
    assert.equal(publication.decision, input.mode);
    process.stdout.write(JSON.stringify({ grantId: grant.grantId, rosterHead: publication.rosterHead }));
  } finally {
    key.fill(0);
  }
}

const input = JSON.parse(readFileSync(0, 'utf8'));
const electron = process.versions.electron ? require('electron') : null;
if (electron?.app) {
  const profile = join(input.directory, 'electron-profile');
  mkdirSync(profile, { recursive: true });
  electron.app.setPath('userData', profile);
  electron.app.disableHardwareAcceleration();
  electron.app.commandLine.appendSwitch('disable-background-networking');
  electron.app.commandLine.appendSwitch('no-proxy-server');
  electron.app.commandLine.appendSwitch('host-resolver-rules', 'MAP relay.pawtalk.net 127.0.0.1');
}
Promise.resolve(electron?.app.whenReady()).then(async () => {
  await main(input, electron);
  if (electron) electron.app.exit(0);
}).catch(error => {
  console.error(error);
  process.exitCode = 1;
  if (electron) electron.app.exit(1);
});
