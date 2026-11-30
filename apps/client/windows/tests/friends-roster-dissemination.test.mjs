import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { CredentialStore } from '../electron/credentials.cjs';
import { FriendsIdentity } from '../electron/friends-identity.cjs';
import { FriendsDeviceIdentity } from '../electron/friends-device-identity.cjs';
import { DMRosterCheckpointStore } from '../electron/dm-roster-checkpoint-store.cjs';
import { DMRosterReader } from '../electron/dm-roster-reader.cjs';
import { FriendsRelayAdmissions } from '../electron/friends-relay-admissions.cjs';
import { publishFriendsRosterToAdmittedRelays } from '../electron/friends-roster-dissemination.cjs';
import { fixtureAdmissionStorage, fixtureProtector } from './dm-relay-roster-publication-client.cjs';

const id = value => value.toString(16).padStart(64, '0');
const status = (accepted, pending, quarantined, nextCursor = null) => ({ accepted, pending, quarantined, nextCursor });

async function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-roster-dissemination-'));
  const key = randomBytes(32);
  t.after(() => {
    key.fill(0);
    rmSync(directory, { recursive: true, force: true });
  });
  let now = 1_800_000_000_000;
  const clock = () => now;
  const requireCurrent = () => true;
  const credentials = new CredentialStore(directory, fixtureProtector(key));
  const identity = new FriendsIdentity(credentials);
  const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  const { profileId } = await identity.create();
  const local = await identity.initializeLocalRoster({ expectedProfileId: profileId, devices, rosters, clock, requireCurrent,
    expiresAtMs: clock() + 60_000, writerValidUntilMs: clock() + 120_000 });
  assert.equal(local.status, 'ready');
  const storage = fixtureAdmissionStorage(credentials);
  const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
  const input = { identity, devices, rosters, admissions, profileId, localDeviceId: local.deviceId,
    expectedRosterHead: local.rosterHead, requireCurrent, clock };
  return { input, advance(ms) { now += ms; }, async admit(index, extra = {}) {
    const result = { origin: `https://relay-${index}.pawtalk.net`, relayId: id(index), generationId: id(100),
      fingerprint: id(200), grantId: `grant-${index}`, profileId, deviceId: local.deviceId,
      expiresAtMs: clock() + 30_000, ...extra };
    assert.equal((await admissions.save({ result, expectedRevision: 0, requireCurrent })).status, 'saved');
    return result;
  } };
}

test('a bounded protected sweep visits only this device’s admitted, nonretired routes and preserves exact results', async t => {
  const { input, admit } = await fixture(t);
  for (let index = 1; index <= 34; index++) await admit(index);
  const retired = await admit(35);
  assert.equal((await input.admissions.retire({ result: retired, expectedRevision: 1, requireCurrent: input.requireCurrent })).status,
    'retired');
  await admit(36, { deviceId: id(300) });
  const attempts = [];
  const publish = async ({ route, expectedRosterHead, withCurrentRoute }) => {
    assert.equal(expectedRosterHead, input.expectedRosterHead);
    assert.deepEqual(Object.keys(route).sort(), ['generationId', 'origin', 'relayId', 'tlsFingerprint']);
    return withCurrentRoute(() => {
      attempts.push(route.relayId);
      if (route.relayId === id(1)) throw Error('relay did not return a reply');
      if (route.relayId === id(2)) return { decision: 'quarantined' };
      if (route.relayId === id(3)) return { decision: 'accepted', rosterHead: id(999) };
      return { decision: 'unchanged', rosterHead: expectedRosterHead };
    });
  };
  const withCurrentRoute = (route, work) => route.relayId === id(4) ? null : work();
  assert.deepEqual(await publishFriendsRosterToAdmittedRelays({ ...input, publish, withCurrentRoute }), status(28, 3, 1, 1));
  assert.deepEqual(await publishFriendsRosterToAdmittedRelays({ ...input, publish, withCurrentRoute, cursor: 1 }), status(2, 0, 0));
  assert.deepEqual(attempts, Array.from({ length: 34 }, (_, index) => id(index + 1)).filter(value => value !== id(4)));
});

test('the actual publisher refuses a mismatched local head before dialing and never contacts an expired admission', async t => {
  const { input, admit, advance } = await fixture(t);
  await admit(1);
  await admit(2, { expiresAtMs: input.clock() + 1 });
  advance(1);
  const calls = [];
  const openTLS = origin => {
    calls.push(origin);
    throw Error('test stops at scoped TLS dial');
  };
  assert.equal(await publishFriendsRosterToAdmittedRelays({ ...input, expectedRosterHead: id(9), openTLS }), null);
  assert.deepEqual(calls, []);
  assert.deepEqual(await publishFriendsRosterToAdmittedRelays({ ...input, openTLS }), status(0, 1, 0));
  assert.deepEqual(calls, ['https://relay-1.pawtalk.net']);
});

test('a revoked caller discards a late result and skips remaining routes', async t => {
  const { input, admit } = await fixture(t);
  await admit(1);
  await admit(2);
  const controller = new AbortController();
  const attempts = [];
  const publish = async ({ route, expectedRosterHead, requireCurrent }) => {
    attempts.push(route.relayId);
    assert.equal(requireCurrent(), true);
    controller.abort();
    assert.equal(requireCurrent(), false);
    return { decision: 'accepted', rosterHead: expectedRosterHead };
  };
  assert.equal(await publishFriendsRosterToAdmittedRelays({ ...input, publish, localDeviceId: id(9) }), null);
  assert.equal(await publishFriendsRosterToAdmittedRelays({ ...input, publish, signal: controller.signal }), null);
  assert.deepEqual(attempts, [id(1)]);
});
