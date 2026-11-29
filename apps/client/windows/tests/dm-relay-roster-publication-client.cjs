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
const { publishCurrentFriendsRoster } = require('../electron/friends-native-roster-publication.cjs');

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

    const endpoint = new URL(input.origin);
    const signal = AbortSignal.timeout(8000);
    async function openTLS(origin, fingerprint, { signal }) {
      assert.equal(origin, input.origin);
      assert.equal(fingerprint, input.expected.fingerprint);
      const socket = connect({
        host: endpoint.hostname, port: Number(endpoint.port), ca: input.certPem, rejectUnauthorized: true,
        minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ALPNProtocols: ['http/1.1'], signal,
      });
      try {
        await once(socket, 'secureConnect', { signal });
        assert.equal(socket.authorized, true);
        assert.equal(socket.getProtocol(), 'TLSv1.3');
        assert.equal(socket.alpnProtocol, 'http/1.1');
        return { socket, origin };
      } catch (error) {
        socket.destroy();
        throw error;
      }
    }
    let checks = 0;
    const { profileId, relayId, generationId, fingerprint, deviceId, rosterHead } = input.expected;
    const route = { origin: input.origin, relayId, generationId, tlsFingerprint: fingerprint };
    const publish = () => publishCurrentFriendsRoster({
      identity, devices, rosters, profileId, route, grantId: input.grantId, clock, signal, openTLS,
      async withCurrentGrant(grant, work) {
        checks++;
        assert.deepEqual(grant, { origin: input.origin, relayId, generationId, fingerprint,
          grantId: input.grantId, profileId, deviceId });
        assert.equal((await identity.get()).profileId, input.expected.profileId);
        if (input.mode === 'fence-denied') return;
        assert.equal(await work(), undefined);
      },
    });
    if (input.mode === 'denied') {
      await assert.rejects(publish(), { code: 'DM_RELAY_MAILBOX_DENIED' });
    } else if (input.mode === 'fence-denied') {
      await assert.rejects(publish(), { code: 'DM_RELAY_MAILBOX_INVALID' });
    } else {
      assert.deepEqual(await publish(), { decision: input.mode, rosterHead });
    }
    assert.equal(checks, 1);
    process.stdout.write(`PASS ${input.mode} Relay roster through protected Node publication`);
  } finally {
    key.fill(0);
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
