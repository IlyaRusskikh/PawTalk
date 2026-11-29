'use strict';

const assert = require('node:assert/strict');
const { createCipheriv, createDecipheriv, randomBytes } = require('node:crypto');
const { once } = require('node:events');
const { readFileSync } = require('node:fs');
const { connect } = require('node:tls');
const { CredentialStore } = require('../electron/credentials.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { FriendsRelayAdmissions } = require('../electron/friends-relay-admissions.cjs');
const { publishCurrentFriendsRoster } = require('../electron/friends-native-roster-publication.cjs');
const { assertRelayTLSPin } = require('../electron/dm-relay-connection.cjs');

// Real disk CredentialStore with an isolated fixture protector; no Electron
// or platform credential provider is assumed when the Go test invokes Node.
function fixtureProtector(key) {
  return {
    isEncryptionAvailable() { return true; },
    encryptString(value) {
      const nonce = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', key, nonce);
      const ciphertext = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
      return Buffer.concat([nonce, cipher.getAuthTag(), ciphertext]);
    },
    decryptString(bytes) {
      const decipher = createDecipheriv('aes-256-gcm', key, bytes.subarray(0, 12));
      decipher.setAuthTag(bytes.subarray(12, 28));
      return Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]).toString('utf8');
    },
  };
}

// Single-row protected fixture adapter. The isolated test protector keeps
// the grant record encrypted across Node process restarts.
function fixtureAdmissionStorage(credentials) {
  return { async transaction(work) {
    const writes = new Map();
    const keyFor = (space, id) => 'fixture:' + space + ':' + id;
    const result = await work({
      async getState(space, id) {
        const key = keyFor(space, id);
        const encoded = writes.get(key) ?? await credentials.load(key, { required: true });
        return encoded === null ? null : Buffer.from(encoded, 'base64');
      },
      async putState(space, id, value) { writes.set(keyFor(space, id), value.toString('base64')); },
    });
    for (const [key, value] of writes) await credentials.save(key, value);
    return result;
  } };
}

function fixtureTLS({ origin: dialOrigin, certPem }, approvedOrigin, pin, { pinOnly = false } = {}) {
  const endpoint = new URL(dialOrigin);
  return async function openTLS(origin, fingerprint, { signal }) {
    assert.equal(origin, approvedOrigin);
    assert.equal(fingerprint, pin);
    const socket = connect({
      host: endpoint.hostname, port: Number(endpoint.port), ca: certPem, rejectUnauthorized: !pinOnly,
      minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ALPNProtocols: ['http/1.1'], signal,
    });
    try {
      await once(socket, 'secureConnect', { signal });
      if (!pinOnly) assert.equal(socket.authorized, true);
      assertRelayTLSPin(socket, pin);
      assert.equal(socket.getProtocol(), 'TLSv1.3');
      assert.equal(socket.alpnProtocol, 'http/1.1');
      return { socket, origin };
    } catch (error) {
      socket.destroy();
      throw error;
    }
  };
}

async function main() {
  const input = JSON.parse(readFileSync(0, 'utf8'));
  const key = Buffer.from(input.fixtureKey, 'base64');
  assert.equal(key.length, 32);
  try {
    const credentials = new CredentialStore(input.directory, fixtureProtector(key));
    const identity = new FriendsIdentity(credentials);
    const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
    const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
    const clock = () => input.nowMs;
    if (input.mode === 'enroll') {
      const { profileId } = await identity.create();
      const { status, deviceId, rosterHead } = await identity.initializeLocalRoster({
        expectedProfileId: profileId, devices, rosters, clock, requireCurrent: () => true,
        expiresAtMs: clock() + 60_000, writerValidUntilMs: clock() + 120_000,
      });
      assert.equal(status, 'ready');
      process.stdout.write(JSON.stringify({ profileId, deviceId, rosterHead }));
      return;
    }

    const approvedOrigin = 'https://relay.pawtalk.net';
    const signal = AbortSignal.timeout(8000);
    const openTLS = fixtureTLS(input, approvedOrigin, input.expected.fingerprint);
    const { profileId, relayId, generationId, fingerprint, deviceId, rosterHead } = input.expected;
    const route = { origin: approvedOrigin, relayId, generationId, tlsFingerprint: fingerprint };
    const storage = fixtureAdmissionStorage(credentials);
    const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
    const result = { origin: approvedOrigin, relayId, generationId, fingerprint, grantId: input.grantId,
      profileId, deviceId, expiresAtMs: input.grantExpiresAtMs };
    if (input.mode === 'denied') {
      // Exercise a cached local admission that the Relay does not recognize.
      assert.equal((await admissions.save({ result, expectedRevision: 0, requireCurrent: () => true })).status, 'saved');
    } else {
      assert.deepEqual((await admissions.read({ relayId, deviceId })).result, result);
    }
    let current = true;
    let checks = 0;
    const checkedRosters = {
      readStoredProof: rosters.readStoredProof.bind(rosters),
      useCurrentDevice(...args) {
        if (++checks === 2 && input.mode === 'fence-denied') current = false;
        return rosters.useCurrentDevice(...args);
      },
    };
    const publish = () => publishCurrentFriendsRoster({
      identity, devices, rosters: checkedRosters, admissions, profileId, route, clock, signal, openTLS,
      requireCurrent: () => current,
    });
    if (input.mode === 'denied') {
      await assert.rejects(publish(), { code: 'DM_RELAY_MAILBOX_DENIED' });
    } else if (input.mode === 'fence-denied') {
      await assert.rejects(publish(), { code: 'DM_RELAY_MAILBOX_INVALID' });
    } else {
      assert.deepEqual(await publish(), { decision: input.mode, rosterHead });
    }
    assert.equal(checks, 2);
    process.stdout.write(`PASS ${input.mode} Relay roster through protected Node publication`);
  } finally {
    key.fill(0);
  }
}

if (require.main === module) main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});

module.exports = { fixtureProtector, fixtureAdmissionStorage, fixtureTLS };
