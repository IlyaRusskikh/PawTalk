import assert from 'node:assert/strict';
import test from 'node:test';
import register from '../electron/friends-relay-enrollment-ipc.cjs';
import relayPolicy from '../electron/friends-relay-policy.cjs';
import selections from '../electron/friends-relay-selections.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { registerFriendsRelayEnrollmentIPC } = register;
const { FriendsRelaySelections } = selections;
const { DMTransactionalState } = transactional;
const id = letter => letter.repeat(64);
const profileId = id('a');
const peerProfileId = id('b');
const localDeviceId = id('c');
const serverId = 'd'.repeat(32);
const route = Object.freeze({ origin: 'https://relay.pawtalk.net', relayId: id('1'), generationId: id('2'), tlsFingerprint: id('3') });

async function setup(t, initial = true) {
  let durable = new Map();
  let writer;
  const storage = new DMTransactionalState({
    begin() { writer = new Map(durable); },
    commit() { durable = writer; },
    rollback() { writer = undefined; },
    get(key) { const value = writer.get(key); return value === undefined ? null : Buffer.from(value); },
    put(key, value) { writer.set(key, Buffer.from(value)); },
    remove(key) { writer.delete(key); },
    close() {},
  }, profileId);
  t.after(() => storage.close());
  const scope = { localDeviceId, peerProfileId, requireCurrent: () => true };
  const choices = new FriendsRelaySelections({ storage, localProfileId: profileId });
  if (initial) assert.equal((await choices.select({ ...scope, route, expectedRevision: 0 })).status, 'selected');
  const handlers = new Map();
  let focus = 0;
  let document = 0;
  let approve;
  let mayPublish = true;
  let isWriter = true;
  let reuseGrant = false;
  let mayReadOwnRoster = true;
  let changeHeadInReply = false;
  let changeDuringPolicy = false;
  let communityCurrent = true;
  let changeDuringEnrollment = false;
  let rosterHead = id('4');
  const trust = { cutoverDigest: id('5'), anchorDigest: id('6') };
  const operation = [];
  const event = { authorized: true };
  registerFriendsRelayEnrollmentIPC({
    ipcMain: { handle(name, work) { handlers.set(name, work); } },
    authorized(current) { if (!current.authorized) throw new Error('Unauthorized IPC'); },
    captureForeground() {
      const at = focus;
      return () => { if (at !== focus) throw new Error('Focus changed'); };
    },
    captureDocument() {
      const at = document;
      return () => { if (at !== document) throw new Error('Document changed'); };
    },
    withSelectionAccess(work) {
      const at = focus;
      return work({ storage, profileId, localDeviceId, requireCurrent: () => focus === at, signal: new AbortController().signal });
    },
    identity: { async get() { return { profileId, profileKey: 'fixture-profile-key' }; } },
    devices: {},
    rosters: {
      async readStoredProof() { return { approval: { writerDevice: isWriter ? localDeviceId : id('e') } }; },
      async readCurrentDevice() { return { rosterHead }; },
    },
    membership: {
      async findFriendsRelayCommunity(selected) {
        assert.deepEqual(selected, route);
        return communityCurrent ? { serverId, trust } : null;
      },
      async withCurrentFriendsRelayCommunity(approved, work) {
        assert.deepEqual(approved, { route, serverId, ...trust });
        return communityCurrent ? work() : null;
      },
      async openFriendsRelayCommunity(input) {
        operation.push('session');
        assert.equal(input.serverId, serverId);
        return { cutoverDigest: trust.cutoverDigest, policyTrust: trust };
      },
      async readFriendsRelayEnrollmentPolicy(input) {
        if (changeDuringPolicy) await choices.revoke({ ...scope, expectedRevision: 1 });
        return input.withSend(() => {
          operation.push('policy');
          return { maxIntentMs: 5000, maxGrantMs: 60_000 };
        });
      },
    },
    async confirmEnrollment(details) {
      operation.push('confirm');
      assert.deepEqual(details, { profileId, serverId, route });
      return approve ? approve() : true;
    },
    async enroll(input) {
      assert.equal(input.maxGrantMs, 60_000);
      assert.equal(input.expectedRosterHead, rosterHead);
      if (changeDuringEnrollment) communityCurrent = false;
      return input.withCurrentRoute(() => input.withCurrentCommunity(() => {
        operation.push('enroll');
        return { grantId: 'test-exact-grant', reused: reuseGrant };
      }));
    },
    async publish(input) {
      return input.withCurrentRoute(() => input.withCurrentCommunity(() => {
        operation.push('publish');
        if (!mayPublish) throw Error('fixture Relay offline after grant');
        return { decision: 'accepted', rosterHead };
      }));
    },
    async readOwnRoster(input) {
      assert.equal(input.localDeviceId, localDeviceId);
      assert.deepEqual(input.confirmation, { grantId: 'test-exact-grant', rosterHead });
      return input.withCurrentRoute(() => input.withCurrentCommunity(() => {
        operation.push('read-own-roster');
        if (!mayReadOwnRoster) return null;
        return { status: 'unchanged', rosterHead: changeHeadInReply ? id('8') : rosterHead };
      }));
    },
    onChanged(status) { operation.push(status); },
  });
  return {
    event, operation,
    preview: (peer = peerProfileId) => handlers.get('friends-relay-enrollment-preview')(event, peer),
    apply: (...args) => handlers.get('friends-relay-enrollment-apply')(event, ...args),
    confirmWith(value) { approve = value; },
    blur() { focus++; }, navigate() { document++; }, changeRoster() { rosterHead = id('7'); },
    revoke: () => choices.revoke({ ...scope, expectedRevision: 1 }),
    setDenied: denied => relayPolicy.changeFriendsRelayDenylist({ storage, profileId, relayId: route.relayId,
      denied, requireCurrent: scope.requireCurrent }),
    failPublication() { mayPublish = false; }, revokeDuringPolicy() { changeDuringPolicy = true; },
    leaveDuringEnrollment() { changeDuringEnrollment = true; },
    linkedDevice({ reuse = false, read = true, wrongHead = false } = {}) {
      isWriter = false;
      reuseGrant = reuse;
      mayReadOwnRoster = read;
      changeHeadInReply = wrongHead;
    },
  };
}

test('only the one-time native confirmation authorizes a selected route to enroll and publish', async t => {
  const f = await setup(t);
  const preview = await f.preview();
  assert.deepEqual(preview, { status: 'ready', token: preview.token, route });
  assert.equal(preview.token.length, 32);
  assert.deepEqual(await f.apply(preview.token, { route }), { status: 'unavailable' });
  assert.deepEqual(f.operation, []);
  f.confirmWith(() => { f.blur(); return true; });
  assert.deepEqual(await f.apply(preview.token), { status: 'admitted' });
  assert.deepEqual(f.operation, ['confirm', 'session', 'policy', 'enroll', 'publish', 'admitted']);
  assert.deepEqual(await f.apply(preview.token), { status: 'unavailable' });
});

test('unselected routes, stale previews, revocation and closed documents cannot disclose Friends authority', async t => {
  const absent = await setup(t, false);
  assert.deepEqual(await absent.preview(), { status: 'unavailable' });
  absent.event.authorized = false;
  await assert.rejects(absent.preview(), /Unauthorized IPC/);
  const cancelled = await setup(t);
  cancelled.confirmWith(() => false);
  assert.deepEqual(await cancelled.apply((await cancelled.preview()).token), { status: 'cancelled' });
  assert.deepEqual(cancelled.operation, ['confirm']);
  const stale = await setup(t);
  const preview = await stale.preview();
  stale.changeRoster();
  assert.deepEqual(await stale.apply(preview.token), { status: 'unavailable' });
  assert.deepEqual(stale.operation, []);
  const replaced = await setup(t);
  replaced.confirmWith(() => { replaced.navigate(); return true; });
  assert.deepEqual(await replaced.apply((await replaced.preview()).token), { status: 'unavailable' });
  assert.deepEqual(replaced.operation, ['confirm']);
  const revoked = await setup(t);
  revoked.revokeDuringPolicy();
  assert.deepEqual(await revoked.apply((await revoked.preview()).token), { status: 'unavailable' });
  assert.deepEqual(revoked.operation, ['confirm', 'session', 'unavailable']);
  const left = await setup(t);
  left.leaveDuringEnrollment();
  assert.deepEqual(await left.apply((await left.preview()).token), { status: 'unavailable' });
  assert.deepEqual(left.operation, ['confirm', 'session', 'policy', 'unavailable']);
});

test('changing Relay policy retires the enrollment preview even if the route becomes usable again', async t => {
  const f = await setup(t);
  const preview = await f.preview();
  assert.equal(await f.setDenied(true), 'updated');
  assert.equal(await f.setDenied(false), 'updated');
  assert.deepEqual(await f.apply(preview.token), { status: 'unavailable' });
  assert.deepEqual(f.operation, []);
  assert.deepEqual(await f.apply((await f.preview()).token), { status: 'admitted' });
});

test('a saved grant with failed roster publication remains visibly pending', async t => {
  const f = await setup(t);
  f.failPublication();
  assert.deepEqual(await f.apply((await f.preview()).token), { status: 'roster-pending' });
  assert.deepEqual(f.operation, ['confirm', 'session', 'policy', 'enroll', 'publish', 'roster-pending']);
});

test('a linked non-writer confirms its exact admitted roster without publishing', async t => {
  const f = await setup(t);
  f.linkedDevice();
  f.failPublication();
  assert.deepEqual(await f.apply((await f.preview()).token), { status: 'admitted' });
  assert.deepEqual(f.operation, ['confirm', 'session', 'policy', 'enroll', 'read-own-roster', 'admitted']);

  const reused = await setup(t);
  reused.linkedDevice({ reuse: true });
  assert.deepEqual(await reused.apply((await reused.preview()).token), { status: 'already-admitted' });
  assert.deepEqual(reused.operation, ['confirm', 'session', 'policy', 'enroll', 'read-own-roster', 'already-admitted']);
});

test('non-writer enrollment remains pending without a current, exact roster confirmation', async t => {
  for (const mode of [{ read: false }, { wrongHead: true }]) {
    const f = await setup(t);
    f.linkedDevice(mode);
    assert.deepEqual(await f.apply((await f.preview()).token), { status: 'roster-pending' });
    assert.deepEqual(f.operation, ['confirm', 'session', 'policy', 'enroll', 'read-own-roster', 'roster-pending']);
  }
  const changed = await setup(t);
  const preview = await changed.preview();
  changed.linkedDevice();
  assert.deepEqual(await changed.apply(preview.token), { status: 'unavailable' });
  assert.deepEqual(changed.operation, []);
});
