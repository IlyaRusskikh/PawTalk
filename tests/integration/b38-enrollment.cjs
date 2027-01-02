'use strict';

// Installed B38 QA only. Membership is created through the same protected
// invitation endpoints as the Windows client; no Server storage is edited.
const assert = require('node:assert/strict');
const { X509Certificate } = require('node:crypto');
const { readFileSync, writeFileSync, mkdirSync, existsSync } = require('node:fs');
const { dirname, resolve } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { MembershipClient } = require('../../apps/client/windows/electron/membership-client.cjs');
const { createPinnedFixtureFetch } = require('../../apps/client/windows/scripts/protected-fixture-fetch.cjs');
const { FriendsIdentity } = require('../../apps/client/windows/electron/friends-identity.cjs');
const { FriendsDeviceIdentity } = require('../../apps/client/windows/electron/friends-device-identity.cjs');
const { DMRosterCheckpointStore } = require('../../apps/client/windows/electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../../apps/client/windows/electron/dm-roster-reader.cjs');
const { FriendsRelayAdmissions } = require('../../apps/client/windows/electron/friends-relay-admissions.cjs');
const { fetchCheckedFriendsRelayEnrollment } = require('../../apps/client/windows/electron/friends-relay-enrollment-fetch.cjs');
const { enrollCurrentFriendsDevice } = require('../../apps/client/windows/electron/friends-native-enrollment.cjs');
const { publishCurrentFriendsRoster } = require('../../apps/client/windows/electron/friends-native-roster-publication.cjs');
const { fixtureAdmissionStorage, fixtureTLS } = require('../../apps/client/windows/tests/dm-relay-roster-publication-client.cjs');
const stockRosterPolicy = require('../../apps/client/windows/scripts/friends-stock-production-policy.cjs');

function credentialsAt(file, { mustExist = false } = {}) {
  const path = resolve(file);
  if (mustExist) assert.ok(existsSync(path), `missing credential file: ${path}`);
  mkdirSync(dirname(path), { recursive: true });
  const entries = existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {};
  assert.ok(entries && typeof entries === 'object' && !Array.isArray(entries));
  return {
    async load(key) { return entries[key] ?? null; },
    async save(key, value) {
      entries[key] = value;
      writeFileSync(path, JSON.stringify(entries), { mode: 0o600, flag: 'w' });
    },
  };
}

async function retryExplicitEnrollmentUnavailable(method, action, pause = delay, attempts = 8) {
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try { return await action(); }
    catch (error) {
      if (error?.message !== 'RELAY_UNAVAILABLE' || attempt === attempts) {
        throw new Error(`B38 ${method} failed after ${attempt} attempt(s): ${error?.message ?? String(error)}`);
      }
      await pause(1000);
    }
  }
  throw new Error(`B38 ${method} exhausted bounded admission warmup`);
}

async function withTemporaryRelayAddress(membership, record, serverId, approvedOrigin, work) {
  const config = { config: { serverId, name: record.name } };
  await membership.remember({ ...config, address: approvedOrigin }, record.address);
  try { return await work(); }
  finally {
    // The Relay DNS alias is scoped to this installed QA operation. Preserve
    // the Community registry used by stock verification and future launches.
    await membership.remember({ ...config, address: record.address }, approvedOrigin);
  }
}

function makeClient(file, input, { mustExist = false } = {}) {
  const fingerprint = new X509Certificate(input.certPem).fingerprint256.replaceAll(':', '').toLowerCase();
  const origin = new URL(input.origin).origin;
  assert.equal(origin, input.origin);
  assert.match(fingerprint, /^[a-f0-9]{64}$/);
  const credentials = credentialsAt(file, { mustExist });
  const pinnedFetch = createPinnedFixtureFetch(origin, input.certPem);
  const approvedOrigin = input.phase === 'enroll' ? `https://relay.pawtalk.net${new URL(origin).port ? ':' + new URL(origin).port : ''}` : null;
  const openTLS = approvedOrigin && fixtureTLS(input, approvedOrigin, fingerprint,
    { pinOnly: true, allowNoALPN: true });
  const client = new MembershipClient({ credentials,
    fetcher(url, options) {
      const requested = new URL(url);
      if (requested.origin !== origin && requested.origin !== approvedOrigin) throw new Error('unapproved QA origin');
      return pinnedFetch(origin + requested.pathname + requested.search, options);
    },
    async verify(address) {
      const url = new URL(address);
      assert.equal(url.protocol, 'pawtalk:');
      assert.ok([origin, approvedOrigin].includes(new URL('https:' + address.slice('pawtalk:'.length)).origin));
      assert.equal(url.pathname.slice(1).split('/')[0], fingerprint);
      return fingerprint;
    },
    async trust() {}, protectedOnly: true,
    ...(openTLS && { relayEnrollmentFetcher(url, options, guard) {
      assert.equal(new URL(url).origin, approvedOrigin);
      return fetchCheckedFriendsRelayEnrollment(url, options, guard, openTLS);
    } }),
  });
  return { client, fingerprint, approvedOrigin, openTLS };
}

function qaRosterWindow(input = {}) {
  assert.ok(input.rosterWindow === undefined || input.rosterWindow === 'stock');
  return input.rosterWindow === 'stock'
    ? { rosterLifetimeMs: stockRosterPolicy.rosterLifetimeMs, writerLifetimeMs: stockRosterPolicy.writerLifetimeMs }
    : { rosterLifetimeMs: 59_000, writerLifetimeMs: 90_000 };
}

async function friendsDevice(credentials, input = {}) {
  const identity = new FriendsIdentity(credentials);
  const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  const root = await identity.create();
  const { rosterLifetimeMs, writerLifetimeMs } = qaRosterWindow(input);
  const nowMs = Date.now();
  const current = await identity.initializeLocalRoster({ expectedProfileId: root.profileId, devices, rosters,
    // Both choices create genesis immediately before enrollment. The stock
    // choice also requires the matching signed Host operator window.
    expiresAtMs: nowMs + rosterLifetimeMs, writerValidUntilMs: nowMs + writerLifetimeMs,
    requireCurrent: () => true });
  assert.equal(current.status, 'ready');
  const device = await devices.get(root.profileId);
  assert.equal(current.deviceId, device.deviceId);
  return { friendsProfileId: root.profileId, friendsDeviceId: device.deviceId, friendsRosterHead: current.rosterHead };
}

async function prepare(input, factory = makeClient) {
  const { ownerFile, guestFile, serverId } = input;
  assert.match(serverId, /^[a-f0-9]{32}$/);
  assert.notEqual(resolve(ownerFile), resolve(guestFile));
  const ownerSet = factory(ownerFile, input, { mustExist: true });
  const guestSet = factory(guestFile, input);
  const owner = ownerSet.client;
  const guest = guestSet.client;
  const ownerIdentity = await owner.identity();
  const ownerConnection = await owner.openStoredProtectedRuntime(serverId);
  assert.equal(ownerConnection.serverId, serverId);
  assert.equal(ownerConnection.profileId, ownerIdentity.profileId);
  const existing = (await guest.registry()).find(record => record.serverId === serverId);
  let joined;
  if (existing) {
    const session = await guest.openStoredProtectedRuntime(serverId);
    const identity = await guest.identity();
    assert.equal(session.profileId, identity.profileId);
    joined = { profileId: identity.profileId, deviceId: identity.deviceId };
  } else {
    const invitation = await owner.createProtectedInvite(ownerConnection, { maxUses: 1 });
    joined = await guest.redeemProtectedInvite(invitation.link, 'B38 Installed Guest');
  }
  const guestIdentity = await guest.identity();
  assert.equal(joined.profileId, guestIdentity.profileId);
  assert.equal(joined.deviceId, guestIdentity.deviceId);
  assert.notEqual(ownerIdentity.profileId, guestIdentity.profileId);
  return { first: { communityProfileId: ownerIdentity.profileId, communityDeviceId: ownerIdentity.deviceId },
    second: { communityProfileId: guestIdentity.profileId, communityDeviceId: guestIdentity.deviceId } };
}

async function enroll(input, factory = makeClient) {
  const { serverId, relayId, generationId } = input;
  assert.match(serverId, /^[a-f0-9]{32}$/);
  for (const value of [relayId, generationId]) assert.match(value, /^[a-f0-9]{64}$/);
  if (input.participant !== undefined || input.operation !== undefined) {
    assert.ok(['first', 'second'].includes(input.participant));
    assert.ok(['grant', 'roster'].includes(input.operation));
  }
  const parties = [];
  const startedAt = Date.now();
  let firstGrantElapsedMs = null;
  const files = input.participant === 'first' ? [input.ownerFile] :
    input.participant === 'second' ? [input.guestFile] : [input.ownerFile, input.guestFile];
  for (const file of files) {
    const { client: membership, fingerprint, approvedOrigin, openTLS } = factory(file, input, { mustExist: true });
    assert.ok(approvedOrigin && openTLS);
    const record = (await membership.registry()).find(item => item.serverId === serverId);
    assert.ok(record, 'Community participant must first join through prepare');
    const oldSession = await membership.openStoredProtectedRuntime(serverId);
    assert.equal(oldSession.serverId, serverId);
    // The QA-only DNS alias maps to the installed loopback listener. It changes
    // no trust key and cannot bypass the certificate pin or API3 session proof.
    await withTemporaryRelayAddress(membership, record, serverId, approvedOrigin, async () => {
    const route = { origin: approvedOrigin, relayId, generationId, tlsFingerprint: fingerprint };
    const requireCurrent = () => true;
    const withCurrentCommunity = work => membership.withCurrentFriendsRelayCommunity({ route, serverId,
      cutoverDigest: input.cutoverDigest, anchorDigest: oldSession.policyTrust.anchorDigest }, work);
    const connection = await membership.openFriendsRelayCommunity({ route, serverId, requireCurrent,
      withSend: withCurrentCommunity });
    assert.ok(connection, 'current protected Relay enrollment session required');
    const credentials = membership.credentials;
    const identity = new FriendsIdentity(credentials);
    const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
    const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
    const policy = await membership.readFriendsRelayEnrollmentPolicy({ connection, route, requireCurrent,
      withSend: withCurrentCommunity });
    assert.ok(policy, 'installed Relay enrollment policy required');
    // Generate each signed roster only once its live Relay is ready.
    const friends = await friendsDevice(credentials, input);
    const root = await identity.get();
    assert.ok(root, 'current Friends root required');
    const local = await devices.get(root.profileId);
    assert.ok(local, 'current Friends device required');
    const admissions = new FriendsRelayAdmissions({ storage: fixtureAdmissionStorage(credentials),
      profileId: root.profileId, clock: Date.now });
    const common = { membership, connection, identity, devices, rosters, admissions, profileId: root.profileId,
      route, requireCurrent, withCurrentCommunity };
    // Keep diagnostics on the QA caller. The product API intentionally gives
    // both paused ingress and resource pressure the same public 503 response.
    for (const method of ['prepareFriendsRelayEnrollment', 'commitFriendsRelayEnrollment']) {
      const original = membership[method].bind(membership);
      membership[method] = (...args) => retryExplicitEnrollmentUnavailable(method, () => original(...args));
    }
    let grant;
    if (input.operation === 'roster') {
      const saved = await admissions.read({ relayId, deviceId: local.deviceId });
      grant = saved?.retired ? null : saved?.result;
    } else {
      try {
        grant = await enrollCurrentFriendsDevice({ ...common, ...policy });
      } catch (error) {
        throw new Error(`B38 public grant enrollment failed: ${error?.message ?? String(error)}`);
      }
    }
    assert.ok(grant, 'current Community-backed Relay grant required');
    if (input.operation !== 'roster' && firstGrantElapsedMs === null) firstGrantElapsedMs = Date.now() - startedAt;
    let publication;
    if (input.operation !== 'grant') {
      try {
        publication = await publishCurrentFriendsRoster({ ...common, openTLS });
      } catch (error) {
        throw new Error(`B38 signed roster publication failed: ${error?.message ?? String(error)}`);
      }
      assert.ok(['accepted', 'unchanged'].includes(publication?.decision));
    }
    parties.push({ communityProfileId: oldSession.profileId, communityDeviceId: oldSession.deviceId,
      friendsProfileId: root.profileId, friendsDeviceId: local.deviceId,
      friendsRosterHead: publication?.rosterHead ?? friends.friendsRosterHead,
      grantId: grant.grantId });
    });
  }
  if (input.participant) return { party: parties[0], qa: { firstGrantElapsedMs } };
  assert.notEqual(parties[0].friendsProfileId, parties[1].friendsProfileId);
  return { first: parties[0], second: parties[1], qa: { firstGrantElapsedMs } };
}

async function main(input) {
  assert.ok(input && typeof input === 'object' && !Array.isArray(input));
  if (input.phase === 'prepare') return prepare(input);
  if (input.phase === 'enroll') return enroll(input);
  throw new Error(`unsupported B38 phase: ${input.phase}`);
}

if (require.main === module) {
  Promise.resolve().then(() => main(JSON.parse(readFileSync(0, 'utf8'))))
    .then(result => process.stdout.write(JSON.stringify(result) + '\n'), error => {
      console.error(error.stack ?? error);
      process.exitCode = 1;
    });
}

module.exports = { credentialsAt, retryExplicitEnrollmentUnavailable, withTemporaryRelayAddress,
  makeClient, qaRosterWindow, friendsDevice, prepare, enroll, main };
