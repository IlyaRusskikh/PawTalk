import assert from 'node:assert/strict';
import test from 'node:test';
import register from '../electron/friends-relay-enrollment-ipc.cjs';
import relayPolicy from '../electron/friends-relay-policy.cjs';
import selections from '../electron/friends-relay-selections.cjs';
import transactional from '../electron/dm-transactional-state.cjs';
import publicAdmissions from '../electron/friends-relay-admissions.cjs';

const { registerFriendsRelayEnrollmentIPC } = register;
const { FriendsRelaySelections } = selections;
const { DMTransactionalState } = transactional;
const id = letter => letter.repeat(64);
const profileId = id('a');
const peerProfileId = id('b');
const localDeviceId = id('c');
const serverId = 'd'.repeat(32);
const route = Object.freeze({ origin: 'https://relay.pawtalk.net', relayId: id('1'), generationId: id('2'), tlsFingerprint: id('3') });

async function setup(t, initial = true, enableLocal = false) {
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
  const lan = Object.freeze({ origin: 'https://192.168.10.2:7443', relayId: id('8'), generationId: id('9'), tlsFingerprint: id('3') });
  let address = `pawtalk://192.168.10.2:7443/${lan.tlsFingerprint}/v3`;
  let allowedTemporaryProof = true;
  let localReturnBarrier;
  let localReturnStarted;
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
    async withSelectionAccess(work) {
      const at = focus;
      const result = await work({ storage, profileId, localDeviceId, requireCurrent: () => focus === at,
        signal: new AbortController().signal });
      if (localReturnBarrier && operation.includes('local-enroll')) {
        localReturnStarted?.();
        await localReturnBarrier;
        return { status: 'admitted', canStartFirstContact: true };
      }
      return result;
    },
    identity: { async get() { return { profileId, profileKey: 'fixture-profile-key' }; } },
    devices: {},
    rosters: {
      async readStoredProof() { return { approval: { writerDevice: isWriter ? localDeviceId : id('e') } }; },
      async readCurrentDevice() { return { rosterHead }; },
    },
    membership: {
      async findJoinedFriendsLocalRelayCommunity(selected) {
        if (!communityCurrent || selected !== serverId) return null;
        return { serverId, address, origin: lan.origin, tlsFingerprint: lan.tlsFingerprint, ...trust, trust };
      },
      async withCurrentFriendsLocalRelayCommunity(approved, work) {
        return communityCurrent && approved.address === address ? work() : null;
      },
      async openFriendsLocalRelayCommunity(input) {
        assert.equal(input.temporaryRoom, lan);
        assert.equal(input.community.serverId, serverId);
        return input.withSend(() => { operation.push('local-session'); return { cutoverDigest: trust.cutoverDigest, policyTrust: trust }; });
      },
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
    ...(enableLocal && { async confirmTemporaryEnrollment(details) {
      operation.push('local-confirm');
      assert.deepEqual(details, { profileId, serverId, origin: lan.origin, tlsFingerprint: lan.tlsFingerprint });
      return approve ? approve() : true;
    } }),
    async probeTemporaryRoom(input) {
      assert.equal(input.origin, lan.origin);
      assert.equal(input.tlsFingerprint, lan.tlsFingerprint);
      return input.withSend(() => { operation.push('local-probe'); return allowedTemporaryProof ? lan : null; });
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
      if (input.route === lan) {
        return input.withCurrentCommunity(async () => {
          operation.push('local-enroll');
          const { revision } = await input.admissions.read({ relayId: lan.relayId, deviceId: localDeviceId });
          const result = await input.admissions.save({ expectedRevision: revision, requireCurrent: input.requireCurrent,
            result: { origin: lan.origin, relayId: lan.relayId, generationId: lan.generationId, fingerprint: lan.tlsFingerprint,
              profileId, deviceId: localDeviceId, grantId: 'fixture-admission', expiresAtMs: Date.now() + 30_000 } });
          return result ? { grantId: 'fixture-admission', reused: result.status === 'unchanged' } : null;
        });
      }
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
    event, operation, storage, lan,
    hasLocalUI: handlers.has('friends-relay-local-enrollment-preview'),
    previewLocal: (...args) => handlers.get('friends-relay-local-enrollment-preview')(event, ...args),
    applyLocal: (...args) => handlers.get('friends-relay-local-enrollment-apply')(event, ...args),
    changeLocalAddress() { address += 'changed'; },
    removeTemporaryCapability() { allowedTemporaryProof = false; },
    denyLocal: () => relayPolicy.changeFriendsRelayDenylist({ storage, profileId, relayId: lan.relayId,
      denied: true, requireCurrent: scope.requireCurrent }),
    preview: (peer = peerProfileId) => handlers.get('friends-relay-enrollment-preview')(event, peer),
    apply: (...args) => handlers.get('friends-relay-enrollment-apply')(event, ...args),
    confirmWith(value) { approve = value; },
    blur() { focus++; }, navigate() { document++; }, changeRoster() { rosterHead = id('7'); },
    holdLocalReturn(barrier, started) { localReturnBarrier = barrier; localReturnStarted = started; },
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

test('temporary enrollment does not return a late first-contact capability after access or focus loss', async t => {
  for (const [label, invalidate] of [
    ['Paw Lock/navigation', f => f.navigate()],
    ['blur and refocus', f => { f.blur(); f.blur(); }],
  ]) await t.test(label, async t => {
    const f = await setup(t, false, true);
    const { token } = await f.previewLocal(serverId);
    let release;
    let started;
    const reached = new Promise(resolve => { started = resolve; });
    f.holdLocalReturn(new Promise(resolve => { release = resolve; }), started);
    const response = f.applyLocal(token);
    await reached;
    invalidate(f);
    release();
    assert.deepEqual(await response, { status: 'unavailable' });
  });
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


test('temporary LAN preview accepts only a joined server ID and never saves an unbranded route', async t => {
  const disabled = await setup(t, false);
  assert.equal(disabled.hasLocalUI, false);
  const f = await setup(t, false, true);
  assert.deepEqual(await f.previewLocal(f.lan.origin), { status: 'unavailable' });
  assert.deepEqual(await f.previewLocal('0'.repeat(32)), { status: 'unavailable' });
  assert.deepEqual(await f.previewLocal(serverId, f.lan.origin), { status: 'unavailable' });
  const first = await f.previewLocal(serverId);
  assert.deepEqual(first, { status: 'ready', token: first.token });
  assert.deepEqual(f.operation, []);
  assert.deepEqual(await f.apply(first.token), { status: 'unavailable' });
  assert.deepEqual(await f.applyLocal(first.token, f.lan.origin), { status: 'unavailable' });
  f.confirmWith(() => { f.blur(); return true; });
  assert.deepEqual(await f.applyLocal(first.token), { status: 'unavailable' });
  assert.deepEqual(f.operation, ['local-confirm', 'local-probe', 'local-session', 'policy', 'local-enroll']);
  assert.deepEqual(await f.applyLocal(first.token), { status: 'unavailable' });
  const local = await f.storage.transaction(tx => tx.getState('friends-temp-relay-admission', `${profileId}.${localDeviceId}.${serverId}`));
  assert.equal(local, null);
  const ordinary = new publicAdmissions.FriendsRelayAdmissions({ storage: f.storage, profileId });
  assert.deepEqual(await ordinary.read({ relayId: f.lan.relayId, deviceId: localDeviceId }), { revision: 0, retired: false, result: null });
});

test('temporary LAN cancellation, changed Community, unqualified capability and denied Relay stop credential handoff', async t => {
  for (const [label, alter, status, operations] of [
    ['cancel', f => f.confirmWith(() => false), 'cancelled', ['local-confirm']],
    ['changed-address', f => f.confirmWith(() => { f.changeLocalAddress(); return true; }), 'unavailable', ['local-confirm']],
    ['changed-roster', f => f.confirmWith(() => { f.changeRoster(); return true; }), 'unavailable', ['local-confirm']],
    ['navigate', f => f.confirmWith(() => { f.navigate(); return true; }), 'unavailable', ['local-confirm']],
    ['capability missing', f => f.removeTemporaryCapability(), 'unavailable', ['local-confirm', 'local-probe']],
    ['denied Relay', f => f.denyLocal(), 'unavailable', ['local-confirm', 'local-probe']],
  ]) {
    await t.test(label, async t => {
      const f = await setup(t, false, true);
      const { token } = await f.previewLocal(serverId);
      await alter(f);
      assert.deepEqual(await f.applyLocal(token), { status });
      assert.deepEqual(f.operation, operations);
    });
  }
});
