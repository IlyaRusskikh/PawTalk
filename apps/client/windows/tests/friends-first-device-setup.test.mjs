import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import setupModule from '../electron/friends-first-device-setup.cjs';
import identityModule from '../electron/friends-identity.cjs';
import deviceModule from '../electron/friends-device-identity.cjs';
import readerModule from '../electron/dm-roster-reader.cjs';
import checkpointModule from '../electron/dm-roster-checkpoint-store.cjs';
import rosterIPC from '../electron/friends-device-roster-ipc.cjs';

const { createFriendsFirstDeviceSetup } = setupModule;
const { FriendsIdentity } = identityModule;
const { FriendsDeviceIdentity } = deviceModule;
const { DMRosterReader } = readerModule;
const { DMRosterCheckpointStore } = checkpointModule;
const at = 1_800_000_000_000;
const rootSlot = 'pawtalk:friends:root:v1';
const policy = { rosterLifetimeMs: 30_000, writerLifetimeMs: 60_000 };

function open({ records = new Map(), failCheckpoint = false, start = at, initialPolicy = policy, signalSetup } = {}) {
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
    readPolicy: () => currentPolicy, clock: () => clock, ...signalSetup });
  const requireCurrent = () => live;
  const documentCurrent = () => document;
  return { identity, devices, rosters, records,
    now: () => clock,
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

test('the protected roster view projects a signed current device and withholds keys, expiry and late data', async () => {
  const f = open();
  const { profileId } = await f.identity.create();
  const choice = await f.preview(profileId);
  assert.equal((await f.apply(profileId, choice.token)).status, 'ready');
  const local = await f.devices.get(profileId);
  const event = {};
  const channels = new Map();
  let focus = 0;
  let document = 0;
  const capture = read => {
    const expected = read();
    return () => { if (read() !== expected) throw new Error('Retired context'); };
  };
  const readProof = f.rosters.readStoredProof.bind(f.rosters);
  let revoke = false;
  rosterIPC.registerFriendsDeviceRosterIPC({ ipcMain: { handle: (name, handler) => channels.set(name, handler) },
    authorized: source => assert.equal(source, event), captureDocument: () => capture(() => document),
    captureForeground: () => capture(() => focus), identity: f.identity, devices: f.devices, clock: f.now,
    rosters: { useCurrentDevice: f.rosters.useCurrentDevice.bind(f.rosters), async readStoredProof(input) {
      const proof = await readProof(input);
      if (revoke) { document++; focus++; }
      return proof;
    } },
  });
  const list = id => channels.get('friends-device-roster-list')(event, id);
  assert.deepEqual(await list('c'.repeat(64)), { status: 'unavailable' });
  assert.deepEqual(await list(profileId + '\n'), { status: 'unavailable' });
  const stable = [...f.records];
  const view = await list(profileId);
  assert.match(view.rosterHead, /^[a-f0-9]{64}$/);
  assert.deepEqual(view, { status: 'ready', expiresAtMs: choice.expiresAtMs, rosterHead: view.rosterHead, canRevoke: false,
    devices: [{ deviceId: local.deviceId, current: true }] });
  revoke = true;
  assert.deepEqual(await list(profileId), { status: 'locked' });
  revoke = false;
  f.expire();
  assert.deepEqual(await list(profileId), { status: 'roster-expired' });
  assert.deepEqual([...f.records], stable);
});

test('device roster IPC revokes only the exact current writer-approved device after native consent', async () => {
  const writer = open();
  const joining = open();
  const { profileId } = await writer.identity.create();
  const choice = await writer.preview(profileId);
  assert.equal((await writer.apply(profileId, choice.token)).status, 'ready');
  const requireCurrent = () => true;
  const invitation = await writer.devices.issueDeviceLinkInvitation({ profileId, rosters: writer.rosters,
    requireCurrent, clock: writer.now });
  const remote = await joining.identity.prepareDeviceLink({ requireCurrent });
  const answer = await joining.identity.signDeviceLinkResponse({ invite: invitation, requireCurrent, clock: joining.now });
  const link = await writer.devices.confirmDeviceLink({ profileId, invitation, response: answer.response,
    confirmedFingerprint: answer.pairingFingerprint, rosters: writer.rosters, requireCurrent, clock: writer.now });
  assert.ok(link);
  const event = {};
  const handlers = new Map();
  let document = 0;
  let focus = 0;
  let confirm = false;
  let replace = false;
  let prompts = 0;
  let publications = 0;
  let renewals = 0;
  function capture(value) {
    const initial = value();
    return () => assert.equal(value(), initial);
  }
  rosterIPC.registerFriendsDeviceRosterIPC({ ipcMain: { handle: (name, fn) => handlers.set(name, fn) },
    authorized: sender => assert.equal(sender, event), captureDocument: () => capture(() => document),
    captureForeground: () => capture(() => focus), identity: writer.identity, devices: writer.devices,
    rosters: writer.rosters, clock: writer.now, publishRoster(selection) {
      assert.equal(selection.profileId, profileId);
      assert.equal(selection.localDeviceId, before.devices.find(device => device.current).deviceId);
      assert.equal(selection.expectedRosterHead, before.rosterHead);
      assert.equal(selection.requireCurrent(), true);
      publications++;
      if (replace) document++;
      return { accepted: 1, pending: 2, quarantined: 3 };
    }, refreshRoster(selection) {
      assert.equal(selection.profileId, profileId);
      assert.equal(selection.requireCurrent(), true);
      if (replace) document++;
      return 'updated';
    }, renewRoster(selection) {
      assert.equal(selection.profileId, profileId);
      assert.equal(selection.expectedRosterHead, before.rosterHead);
      assert.equal(selection.requireCurrent(), true);
      renewals++;
      if (replace) document++;
      return { status: 'renewed-pending', rosterHead: before.rosterHead };
    }, confirmRevocation(target) {
      assert.deepEqual(target, { profileId, targetDeviceId: remote.deviceId });
      prompts++;
      focus++;
      if (replace) document++;
      return confirm;
    },
  });
  const list = () => handlers.get('friends-device-roster-list')(event, profileId);
  const revoke = (id, head) => handlers.get('friends-device-roster-revoke')(event, profileId, id, head);
  const publish = head => handlers.get('friends-device-roster-publish')(event, profileId, head);
  const refresh = (...args) => handlers.get('friends-device-roster-refresh')(event, profileId, ...args);
  const renew = (...args) => handlers.get('friends-device-roster-renew')(event, profileId, ...args);
  const before = await list();
  assert.equal(before.canRevoke, true);
  assert.equal(before.canRenew, true);
  assert.deepEqual(await renew('0'.repeat(64)), { status: 'unavailable' });
  assert.deepEqual(await renew(before.rosterHead, 'untrusted extra input'), { status: 'unavailable' });
  assert.deepEqual(await renew(before.rosterHead), { status: 'renewed-pending', rosterHead: before.rosterHead });
  assert.deepEqual(await publish('0'.repeat(64)), { status: 'unavailable' });
  assert.deepEqual(await refresh('untrusted extra input'), { status: 'unavailable' });
  assert.deepEqual(await refresh(), { status: 'updated' });
  assert.deepEqual(await publish(before.rosterHead), { status: 'checked', accepted: 1, pending: 2, quarantined: 3 });
  replace = true;
  assert.deepEqual(await renew(before.rosterHead), { status: 'locked' });
  assert.deepEqual(await publish(before.rosterHead), { status: 'locked' });
  assert.deepEqual(await refresh(), { status: 'locked' });
  replace = false;
  assert.equal(publications, 2);
  assert.equal(renewals, 2);
  assert.deepEqual(await revoke(remote.deviceId, '0'.repeat(64)), { status: 'unavailable' });
  assert.deepEqual(await revoke(before.devices.find(device => device.current).deviceId, before.rosterHead), { status: 'unavailable' });
  assert.equal(prompts, 0);
  assert.deepEqual(await revoke(remote.deviceId, before.rosterHead), { status: 'cancelled' });
  confirm = true;
  replace = true;
  assert.deepEqual(await revoke(remote.deviceId, before.rosterHead), { status: 'locked' });
  assert.deepEqual(await list(), before);
  replace = false;
  assert.deepEqual(await revoke(remote.deviceId, before.rosterHead), { status: 'revoked' });
  const after = await list();
  assert.notEqual(after.rosterHead, before.rosterHead);
  assert.deepEqual(after.devices, before.devices.filter(device => device.current));
  assert.deepEqual(await revoke(remote.deviceId, before.rosterHead), { status: 'unavailable' });
  assert.equal(prompts, 3);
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

test('a confirmed Signal setup resumes a committed roster without renewing or replacing it', async () => {
  let failure = true;
  let state = 'missing';
  const prepares = [];
  const f = open({ signalSetup: {
    async readSignalStatus({ requireCurrent }) { assert(requireCurrent()); return state; },
    async prepareSignal({ profileId, rosterHead, requireCurrent }) {
      assert(requireCurrent());
      prepares.push({ profileId, rosterHead });
      if (failure) return { status: 'unavailable' };
      state = 'ready';
      return { status: 'ready' };
    },
  } });
  const { profileId } = await f.identity.create();
  const initial = await f.preview(profileId);
  assert.equal(prepares.length, 0);
  assert.deepEqual(await f.apply(profileId, initial.token), { status: 'unavailable' });
  const stored = [...f.records];
  f.setPolicy(null);
  failure = false;
  const retry = await f.preview(profileId);
  assert.equal(retry.status, 'setup-required');
  assert.equal(retry.expiresAtMs, initial.expiresAtMs);
  assert.equal(prepares.length, 1);
  assert.deepEqual(await f.apply(profileId, retry.token), { status: 'ready' });
  assert.deepEqual(prepares, [prepares[0], prepares[0]]);
  assert.deepEqual([...f.records], stored);
  assert.deepEqual(await f.preview(profileId), { status: 'ready' });
});

test('a legacy Signal confirmation can register existing keys only', async () => {
  const original = open();
  const { profileId } = await original.identity.create();
  assert.deepEqual(await original.apply(profileId, (await original.preview(profileId)).token), { status: 'ready' });
  let status = 'legacy';
  let writes = 0;
  const f = open({ records: original.records, initialPolicy: null, signalSetup: {
    readSignalStatus: async () => status,
    async prepareSignal({ allowCreate }) {
      assert.equal(allowCreate, false);
      writes++;
      status = 'ready';
      return { status };
    },
  } });
  const originalPrompt = await f.preview(profileId);
  assert.equal(originalPrompt.status, 'setup-required');
  status = 'missing';
  assert.deepEqual(await f.apply(profileId, originalPrompt.token), { status: 'unavailable' });
  assert.equal(writes, 0);
  status = 'legacy';
  assert.deepEqual(await f.apply(profileId, (await f.preview(profileId)).token), { status: 'ready' });
  assert.equal(writes, 1);
});
