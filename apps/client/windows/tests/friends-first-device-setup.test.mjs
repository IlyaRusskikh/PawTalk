import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import setupModule from '../electron/friends-first-device-setup.cjs';
import identityModule from '../electron/friends-identity.cjs';
import deviceModule from '../electron/friends-device-identity.cjs';
import readerModule from '../electron/dm-roster-reader.cjs';
import checkpointModule from '../electron/dm-roster-checkpoint-store.cjs';

const { createFriendsFirstDeviceSetup } = setupModule;
const { FriendsIdentity } = identityModule;
const { FriendsDeviceIdentity } = deviceModule;
const { DMRosterReader } = readerModule;
const { DMRosterCheckpointStore } = checkpointModule;
const at = 1_800_000_000_000;
const rootSlot = 'pawtalk:friends:root:v1';
const policy = { rosterLifetimeMs: 30_000, writerLifetimeMs: 60_000 };

function open({ records = new Map(), failCheckpoint = false, start = at, initialPolicy = policy } = {}) {
  let clock = start;
  let currentPolicy = initialPolicy;
  let live = true;
  let document = true;
  const credentials = {
    async load(name) { return records.get(name) ?? null; },
    async save(name, value) {
      if (failCheckpoint && name.startsWith('pawtalk:friends:roster-checkpoint:')) throw new Error('fixture checkpoint failure');
      records.set(name, value);
    },
  };
  const identity = new FriendsIdentity(credentials);
  const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  const setup = createFriendsFirstDeviceSetup({ identity, devices, rosters,
    readPolicy: () => currentPolicy, clock: () => clock });
  const requireCurrent = () => live;
  const documentCurrent = () => document;
  return { identity, devices, rosters, records,
    preview: (profileId, extra) => setup.preview({ profileId, requireCurrent, documentCurrent, ...extra }),
    apply: (profileId, token, extra) => setup.apply({ profileId, token, requireCurrent, ...extra }),
    expire() { clock = at + 30_000; }, lock() { live = false; }, navigate() { document = false; },
    setPolicy(value) { currentPolicy = value; },
  };
}

test('the preview is read-only and explicit first-device setup leaves a ready public status after reopen', async () => {
  const f = open();
  const { profileId, profileKey } = await f.identity.create();
  const choice = await f.preview(profileId);
  assert.deepEqual(choice, { status: 'setup-required', token: choice.token, expiresAtMs: at + 30_000, writerValidUntilMs: at + 60_000 });
  assert.match(choice.token, /^[a-f0-9]{32}$/);
  assert.deepEqual([...f.records.keys()], [rootSlot]);
  assert.equal(await f.devices.get(profileId), null);
  assert.deepEqual(await f.apply('b'.repeat(64), choice.token), { status: 'unavailable' });
  assert.deepEqual(await f.apply(profileId, choice.token), { status: 'ready' });
  assert.deepEqual(await f.apply(profileId, choice.token), { status: 'unavailable' });
  const signed = await f.rosters.readStoredProof({ localProfileId: profileId, pinnedRoot: profileKey, nowMs: at });
  assert.equal(signed.record.expiresAtMs, choice.expiresAtMs);
  assert.equal(signed.approval.validUntilMs, choice.writerValidUntilMs);
  const device = await f.devices.get(profileId);
  assert.deepEqual(signed.record.devices, [{ deviceId: device.deviceId, deviceKey: device.deviceKey }]);

  const reopened = open({ records: f.records, initialPolicy: null });
  const stable = [...f.records];
  assert.deepEqual(await reopened.preview(profileId), { status: 'ready' });
  reopened.expire();
  assert.deepEqual(await reopened.preview(profileId), { status: 'roster-expired' });
  assert.deepEqual([...f.records], stable, 'expiry must not renew the roster');
});

test('first-device setup withholds writes on no policy, policy replacement, expiry, lock, abort or document change', async t => {
  for (const scenario of ['absent-policy', 'invalid-policy', 'policy-replaced', 'expired', 'locked', 'aborted', 'navigated']) {
    await t.test(scenario, async () => {
      const f = open({ initialPolicy: scenario === 'absent-policy' ? null : scenario === 'invalid-policy'
        ? { ...policy, writerLifetimeMs: 1 } : policy });
      const { profileId } = await f.identity.create();
      const preview = await f.preview(profileId);
      const stable = [...f.records];
      if (scenario.endsWith('-policy')) assert.deepEqual(preview, { status: 'policy-required' });
      else {
        assert.equal(preview.status, 'setup-required');
        const controller = new AbortController();
        if (scenario === 'policy-replaced') f.setPolicy({ ...policy, writerLifetimeMs: 59_999 });
        if (scenario === 'expired') f.expire();
        if (scenario === 'locked') f.lock();
        if (scenario === 'aborted') controller.abort();
        if (scenario === 'navigated') f.navigate();
        const expected = scenario === 'policy-replaced' ? 'policy-required' : scenario === 'expired' ? 'roster-expired' : 'locked';
        assert.deepEqual(await f.apply(profileId, preview.token, { signal: controller.signal }), { status: expected });
      }
      assert.deepEqual([...f.records], stable);
      assert.equal(await f.devices.get(profileId), null);
    });
  }
});

test('a failed checkpoint write can resume an exact first roster without generating a second device', async () => {
  const f = open({ failCheckpoint: true });
  const { profileId, profileKey } = await f.identity.create();
  const choice = await f.preview(profileId);
  assert.deepEqual(await f.apply(profileId, choice.token), { status: 'unavailable' });
  const interrupted = (await f.identity.readLocalRosterSetup(profileId)).genesis;
  assert.equal(interrupted.record.expiresAtMs, choice.expiresAtMs);
  const originalDevice = await f.devices.get(profileId);
  const reopened = open({ records: f.records, start: at + 1000 });
  const retry = await reopened.preview(profileId);
  assert.equal(retry.status, 'setup-required');
  assert.equal(retry.expiresAtMs, choice.expiresAtMs);
  assert.equal(retry.writerValidUntilMs, choice.writerValidUntilMs);
  assert.notEqual(retry.token, choice.token);
  assert.deepEqual(await reopened.apply(profileId, retry.token), { status: 'ready' });
  assert.deepEqual(await reopened.devices.get(profileId), originalDevice);
  assert.deepEqual(await reopened.rosters.readStoredProof({ localProfileId: profileId, pinnedRoot: profileKey, nowMs: at }), interrupted);
});

test('legacy and recovered root-only identities are directed to recovery', async () => {
  const { privateKey } = generateKeyPairSync('ed25519');
  const legacy = privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url');
  const f = open({ records: new Map([[rootSlot, legacy]]) });
  const { profileId } = await f.identity.get();
  assert.deepEqual(await f.preview(profileId), { status: 'recovery-required' });
  assert.deepEqual(await f.apply(profileId, 'a'.repeat(32)), { status: 'unavailable' });
  assert.deepEqual([...f.records], [[rootSlot, legacy]]);
});
