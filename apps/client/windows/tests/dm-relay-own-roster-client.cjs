'use strict';

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { CredentialStore } = require('../electron/credentials.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { FriendsRelayAdmissions } = require('../electron/friends-relay-admissions.cjs');
const { readRelayOwnRoster } = require('../electron/dm-relay-own-roster.cjs');
const { refreshCurrentFriendsOwnRoster } = require('../electron/friends-native-own-roster-read.cjs');
const { fixtureProtector, fixtureAdmissionStorage, fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');

async function main() {
  const input = JSON.parse(readFileSync(0, 'utf8'));
  const key = Buffer.from(input.fixtureKey, 'base64');
  assert.equal(key.length, 32);
  const clock = () => input.nowMs;
  const requireCurrent = () => true;
  function open(label) {
    const credentials = new CredentialStore(join(input.directory, label), fixtureProtector(key));
    const identity = new FriendsIdentity(credentials);
    const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
    const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
    return { credentials, identity, devices, rosters };
  }
  try {
    const target = open('reader');
    if (input.mode === 'prepare') {
      const writer = open('writer');
      const { profileId, profileKey } = await writer.identity.create();
      const scope = { localProfileId: profileId, pinnedRoot: profileKey };
      const started = await writer.identity.initializeLocalRoster({ expectedProfileId: profileId, devices: writer.devices,
        rosters: writer.rosters, clock, requireCurrent, expiresAtMs: clock() + 60_000, writerValidUntilMs: clock() + 120_000 });
      assert.equal(started.status, 'ready');
      const proof = () => writer.rosters.readStoredProof({ ...scope, nowMs: clock() });
      const proofs = [await proof()];
      async function link(party, adopt) {
        const invite = await writer.devices.issueDeviceLinkInvitation({ profileId, rosters: writer.rosters, requireCurrent, clock });
        assert.equal((await party.identity.prepareDeviceLink({ requireCurrent })).status, 'ready');
        const answer = await party.identity.signDeviceLinkResponse({ invite, requireCurrent, clock });
        assert.equal(answer.status, 'ready');
        const confirmedFingerprint = answer.pairingFingerprint;
        const result = await writer.devices.confirmDeviceLink({ profileId, invitation: invite, response: answer.response,
          confirmedFingerprint, rosters: writer.rosters, requireCurrent: value => value === confirmedFingerprint, clock });
        assert.ok(result);
        proofs.push(await proof());
        if (!adopt) return;
        const linked = await party.identity.adoptDeviceLink({ result, rosters: party.rosters,
          confirmedFingerprint, requireCurrent: value => value === confirmedFingerprint, clock });
        assert.equal(linked.status, 'linked');
        return linked;
      }
      const linked = await link(target, true);
      await link(open('third'), false);
      await link(open('fourth'), false);
      const { head } = await writer.rosters.readCheckpoint(scope);
      const removal = await writer.devices.revokeRosterDevice({ profileId, targetDeviceId: linked.deviceId,
        expectedRosterHead: head.digest, rosters: writer.rosters, requireCurrent, clock });
      assert.ok(removal);
      proofs.push(await proof());
      process.stdout.write(JSON.stringify({ profileId, deviceId: linked.deviceId, proofs }));
      return;
    }

    const { profileId, deviceId, relayId, generationId, fingerprint, grantId } = input;
    const root = await target.identity.get();
    assert.equal(root.profileId, profileId);
    const scope = { localProfileId: profileId, pinnedRoot: root.profileKey };
    const before = await target.rosters.readCheckpoint(scope);
    assert.equal(before.head.digest, input.beforeHead);
    const origin = 'https://relay.pawtalk.net';
    const route = { origin, relayId, generationId, tlsFingerprint: fingerprint };
    const saved = { origin, relayId, generationId, fingerprint, grantId, profileId, deviceId,
      expiresAtMs: input.grantExpiresAtMs };
    const admissions = new FriendsRelayAdmissions({ storage: fixtureAdmissionStorage(target.credentials), profileId, clock });
    if (input.mode === 'older-relay') {
      assert.equal((await admissions.save({ result: saved, expectedRevision: 0, requireCurrent })).status, 'saved');
    } else {
      assert.deepEqual((await admissions.read({ relayId, deviceId })).result, saved);
    }
    const controller = new AbortController();
    const confirmingEnrollment = input.mode.startsWith('enrollment-');
    let communityCurrent = true;
    const status = await refreshCurrentFriendsOwnRoster({ ...target, admissions, profileId, localDeviceId: deviceId,
      route, requireCurrent, clock, signal: controller.signal, openTLS: fixtureTLS(input, origin, fingerprint),
      ...(confirmingEnrollment && {
        confirmation: { grantId: input.mode === 'enrollment-wrong-grant' ? 'different-grant' : grantId, rosterHead: input.beforeHead },
        withCurrentCommunity: work => communityCurrent ? work() : null,
      }),
      ...(input.mode === 'enrollment-wrong-grant' && { read() { assert.fail('a different admission grant reached the wire'); } }),
      ...(input.mode === 'enrollment-community-changed' && { async read(input) {
        const reply = await readRelayOwnRoster(input);
        communityCurrent = false;
        return reply;
      } }),
      ...(input.mode === 'lock-after-response' && { async read(input) {
        const reply = await readRelayOwnRoster(input);
        assert.equal(reply.chain.length, 2);
        controller.abort();
        return reply;
      } }),
    });
    const checkpoint = await target.rosters.readCheckpoint(scope);
    if (input.mode === 'lock-after-response') assert.equal(controller.signal.aborted, true);
    switch (input.mode) {
      case 'updated':
      case 'unchanged':
      case 'enrollment-confirmed':
        assert.deepEqual(status, { status: input.mode === 'enrollment-confirmed' ? 'unchanged' : input.mode, rosterHead: input.afterHead });
        assert.equal(checkpoint.head.digest, input.afterHead);
        break;
      default:
        assert.equal(status, null);
        assert.deepEqual(checkpoint, before);
    }
    process.stdout.write(`PASS protected own roster ${input.mode}`);
  } finally {
    key.fill(0);
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
