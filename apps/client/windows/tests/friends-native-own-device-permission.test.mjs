import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { friendsRosterRecordFrame, friendsRosterWriterFrame } from '../../../../shared/friends-device-roster.mjs';
import { CredentialStore } from '../electron/credentials.cjs';
import { DMRosterCheckpointStore } from '../electron/dm-roster-checkpoint-store.cjs';
import { DMRosterReader } from '../electron/dm-roster-reader.cjs';
import { FriendsRelayAdmissions } from '../electron/friends-relay-admissions.cjs';
import { signFriendsSignalIdentityProof } from '../electron/friends-signal-identity.cjs';
import { friendsProfileIdForRoot } from '../electron/friends-root-public.cjs';
import { createAdmittedOwnDeviceSyncPermissionReader, readAdmittedOwnDeviceSyncPermission } from '../electron/friends-native-own-device-permission.cjs';
import { createFriendsOwnDeviceSyncAuthority } from '../electron/friends-own-device-sync-authority.cjs';
import { fixtureAdmissionStorage, fixtureProtector } from './dm-relay-roster-publication-client.cjs';
import { registerFriendsOwnDeviceRelayIPC } from '../electron/friends-own-device-relay-ipc.cjs';
import { registerTemporaryFriendsOwnDeviceSyncIPC } from '../electron/friends-temporary-own-device-ipc.cjs';
import { beginTemporaryOwnDeviceChoice, readTemporaryOwnDeviceSelection } from '../electron/friends-temporary-own-device-choice.cjs';
import { changeOwnDeviceRelayChoice, readOwnDeviceRelayChoice, readOwnDeviceRelayRoster } from '../electron/friends-own-device-relay-choice.cjs';
import { createFriendsOwnDeviceRelayRuntime } from '../electron/friends-own-device-relay-runtime.cjs';
import { changeFriendsRelayDenylist } from '../electron/friends-relay-policy.cjs';

function keyPair() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  return { privateKey, deviceKey, deviceId: createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex') };
}

async function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-own-device-permission-'));
  const key = randomBytes(32);
  t.after(() => {
    key.fill(0);
    rmSync(directory, { recursive: true, force: true });
  });
  let now = 1_800_000_000_000;
  const clock = () => now;
  const root = keyPair(), local = keyPair(), peer = keyPair(), secondPeer = keyPair();
  const profileKey = root.deviceKey;
  const profileId = friendsProfileIdForRoot(profileKey);
  const approval = { writerDevice: local.deviceId, writerKey: local.deviceKey,
    afterRevision: 0, afterDigest: null, formerAuthority: null, validUntilMs: now + 40_000 };
  const frame = friendsRosterWriterFrame(profileKey, approval);
  const signed = sign(null, frame, root.privateKey);
  approval.signature = signed.toString('base64url');
  const authority = createHash('sha256').update(frame).update(signed).digest('hex');
  const devicesInRoster = [local, peer, secondPeer].map(({ deviceKey, deviceId }) => ({ deviceKey, deviceId }))
    .sort((a, b) => a.deviceId.localeCompare(b.deviceId));
  const record = { revision: 1, predecessor: null, expiresAtMs: now + 30_000, devices: devicesInRoster };
  record.signature = sign(null, friendsRosterRecordFrame(profileKey, authority, record), local.privateKey).toString('base64url');
  const credentials = new CredentialStore(directory, fixtureProtector(key));
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  const saved = await rosters.observe({ localProfileId: profileId, pinnedRoot: profileKey,
    proof: { version: 2, root: profileKey, approval, record }, nowMs: now });
  const rosterHead = saved.head.digest;
  const proof = (device, value) => signFriendsSignalIdentityProof({
    profileId, deviceId: device.deviceId, rosterHead, devicePrivateKey: device.privateKey,
    signalPublicKey: Buffer.concat([Buffer.from([5]), Buffer.alloc(32, value)]).toString('base64url'),
  });
  const localProof = proof(local, 5), peerSignalProof = proof(peer, 6);
  const identity = { get: () => ({ profileId, profileKey }) };
  const devices = { get: () => ({ profileId, deviceId: local.deviceId, deviceKey: local.deviceKey }),
    issueSignalIdentityProof: () => localProof };
  const storage = fixtureAdmissionStorage(credentials);
  const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
  const route = { origin: 'https://relay.pawtalk.net', relayId: '1'.repeat(64),
    generationId: '2'.repeat(64), tlsFingerprint: '3'.repeat(64) };
  const admission = { origin: route.origin, relayId: route.relayId, generationId: route.generationId,
    fingerprint: route.tlsFingerprint, grantId: 'approved-own-device-grant', profileId, deviceId: local.deviceId,
    expiresAtMs: now + 20_000 };
  const requireCurrent = () => true;
  assert.equal((await admissions.save({ result: admission, expectedRevision: 0, requireCurrent })).status, 'saved');
  const api = { PublicKey: { deserialize: bytes => ({ serialize: () => bytes }) } };
  const input = { identity, devices, rosters, admissions, storage, api, profileId, role: 'sender', deviceId: local.deviceId,
    senderDeviceId: local.deviceId, recipientDeviceId: peer.deviceId, route, clock, requireCurrent, signal: new AbortController().signal };
  const response = { rosterHead, routeRevision: 4, expiresAtMs: now + 15_000, peerSignalProof };
  return { input, admission, response, localProof, secondPeerId: secondPeer.deviceId, secondPeerProof: proof(secondPeer, 7),
    advance(ms) { now += ms; } };
}

test('the validated lookup grants only the exact current admitted direction and stops after grant retirement', async t => {
  const { input, admission, response, localProof } = await fixture(t);
  const query = async ({ authority, localSignalProof, rosterHead }) => {
    assert.deepEqual(localSignalProof, localProof);
    assert.equal(rosterHead, response.rosterHead);
    return authority.withCurrent(() => response);
  };
  const approval = await readAdmittedOwnDeviceSyncPermission({ ...input, query });
  assert.equal(approval.context.routeRevision, response.routeRevision);
  const resolver = createFriendsOwnDeviceSyncAuthority({ ...input, readPermission: () => approval });
  const request = { profileId: input.profileId, role: input.role, requireCurrent: input.requireCurrent, signal: input.signal };
  assert.equal((await resolver.acquire(request))?.deviceId, input.deviceId);
  assert.equal(await resolver.acquire({ ...request, role: 'recipient' }), null);
  assert.equal((await input.admissions.retire({ result: admission, expectedRevision: 1, requireCurrent: input.requireCurrent })).status, 'retired');
  assert.equal(await approval.withCurrent(() => assert.fail('retired grant authorized an operation')), null);
  assert.equal(await readAdmittedOwnDeviceSyncPermission({ ...input, query: () => assert.fail('dialed a retired route') }), null);
});

test('the lookup rejects another device proof, extended expiry, wrong route and late foreground result', async t => {
  const { input, response, localProof, advance } = await fixture(t);
  for (const mismatch of [{ peerSignalProof: localProof }, { expiresAtMs: response.expiresAtMs + 8_000 },
    { routeRevision: 0 }, { rosterHead: '7'.repeat(64) }]) {
    assert.equal(await readAdmittedOwnDeviceSyncPermission({ ...input, query: () => ({ ...response, ...mismatch }) }), null);
  }
  assert.equal(await readAdmittedOwnDeviceSyncPermission({ ...input, route: { ...input.route, generationId: '4'.repeat(64) },
    query: () => assert.fail('dialed the wrong generation') }), null);
  let live = true;
  assert.equal(await readAdmittedOwnDeviceSyncPermission({ ...input, requireCurrent: () => live,
    query: () => { live = false; return response; } }), null);
  assert.equal(await readAdmittedOwnDeviceSyncPermission({ ...input, query: () => { advance(15_000); return response; } }), null);
});

test('a protected live lease reuses one network lookup without widening access after revocation', async t => {
  const { input, admission, response } = await fixture(t);
  let queries = 0;
  let windowActive = true;
  const reader = createAdmittedOwnDeviceSyncPermissionReader({
    ...input, requireCurrent: () => windowActive,
    query: ({ authority }) => authority.withCurrent(() => {
      queries++;
      return response;
    }),
  });
  const [first, second] = await Promise.all([reader(input), reader(input)]);
  assert.equal(first.context.routeRevision, second.context.routeRevision);
  assert.equal(queries, 1);
  assert.equal(await reader({ ...input, requireCurrent: () => false }), null);
  assert.equal(await reader({ ...input, role: 'recipient' }), null);
  assert.equal((await input.admissions.retire({ result: admission, expectedRevision: 1, requireCurrent: input.requireCurrent })).status, 'retired');
  assert.equal(await reader(input), null);
  windowActive = false;
  assert.equal(await first.withCurrent(() => assert.fail('window allowed a stale grant')), null);
  assert.equal(queries, 1);
});

test('room controls require a native confirmation, save before handoff and cancel locally before revoke', async t => {
  const { input, response } = await fixture(t);
  const handlers = new Map();
  const event = {};
  const serverId = 'a'.repeat(32);
  const peerId = input.recipientDeviceId;
  const room = { serverId, authorityId: '4'.repeat(64), relayId: input.route.relayId, generationId: input.route.generationId };
  const approval = { digest: '5'.repeat(64), rosterHead: response.rosterHead, permissionRevisions: [0, 0],
    permissionExpiresAtMs: response.expiresAtMs };
  const selection = () => readTemporaryOwnDeviceSelection({ ...input, peerDeviceId: peerId });
  let documentEpoch = 0, foregroundEpoch = 0, allowPrompt = true, replaceDocument = false;
  let prompts = 0, submissions = 0, revocations = 0;
  const checkEpoch = (current, name) => {
    const saved = current();
    return () => { if (saved !== current()) throw new Error(name); };
  };
  registerTemporaryFriendsOwnDeviceSyncIPC({
    ipcMain: { handle: (name, work) => handlers.set(name, work) },
    authorized: provided => assert.equal(provided, event),
    captureDocument: () => checkEpoch(() => documentEpoch, 'document changed'),
    captureForeground: () => checkEpoch(() => foregroundEpoch, 'foreground changed'),
    withSelectionAccess: work => work({ ...input, localDeviceId: input.deviceId }),
    identity: input.identity, devices: input.devices, rosters: input.rosters, clock: input.clock,
    membership: { findJoinedFriendsLocalRelayCommunity: id => id === serverId ? { serverId } : null },
    acquireRoom: async scope => {
      assert.equal(scope.serverId, serverId);
      return { route: input.route, authorityId: room.authorityId, release() {} };
    },
    async confirmChoice() {
      prompts++;
      foregroundEpoch++;
      if (replaceDocument) documentEpoch++;
      return allowPrompt;
    },
    createControl: () => ({
      prepareOffer(scope) {
        assert.deepEqual(scope.expected, room);
        assert.equal(scope.peerDeviceId, peerId);
        return approval;
      },
      async confirmPrepared(_scope, offer, remember) {
        assert.deepEqual(offer, approval);
        assert.equal(await remember(approval), true);
        assert.deepEqual((await selection()).choice.approval, approval);
        submissions++;
        return { status: 'waiting', digest: approval.digest, approval };
      },
      async revoke(scope) {
        const { choice } = await selection();
        assert.equal(choice.status, 'closed');
        assert.equal(scope.digest, choice.digest);
        return ++revocations === 1 ? null : { status: 'revoked', digest: choice.digest };
      },
    }),
  });
  const list = () => handlers.get('friends-temporary-own-device-sync-list')(event, serverId);
  const change = (action, peer = peerId, server = serverId) =>
    handlers.get('friends-temporary-own-device-sync-change')(event, server, peer, action);
  assert.equal((await change('approve', '0'.repeat(64))).status, 'unavailable');
  assert.equal((await change('approve', peerId, '0'.repeat(32))).status, 'unavailable');
  assert.equal(prompts, 0);
  allowPrompt = false;
  assert.deepEqual(await change('approve'), { status: 'cancelled' });
  assert.equal(await selection(), null);
  allowPrompt = true;
  replaceDocument = true;
  assert.deepEqual(await change('approve'), { status: 'locked' });
  assert.equal(submissions, 0);
  replaceDocument = false;
  assert.deepEqual(await change('approve'), { status: 'waiting' });
  assert.equal((await list()).devices.find(device => device.deviceId === peerId).status, 'waiting');
  assert.deepEqual(await change('revoke'), { status: 'closing' });
  assert.equal((await list()).devices.find(device => device.deviceId === peerId).status, 'closing');
  assert.deepEqual(await change('revoke'), { status: 'closed' });
  assert.equal((await list()).devices.find(device => device.deviceId === peerId).status, 'off');
});

test('supervisor reconciles a waiting room before starting bootstrap and preserves a configured permanent route', { timeout: 5000 }, async t => {
  const { input, response } = await fixture(t);
  const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId, signal: input.signal,
    requireCurrent: input.requireCurrent };
  const room = { serverId: '4'.repeat(32), authorityId: '5'.repeat(64), relayId: '6'.repeat(64), generationId: '7'.repeat(64) };
  const choiceScope = { ...scope, deviceId: input.deviceId, peerDeviceId: input.recipientDeviceId, temporaryRoom: room };
  const approval = { digest: '8'.repeat(64), rosterHead: response.rosterHead, permissionRevisions: [0, 0],
    permissionExpiresAtMs: response.expiresAtMs };
  assert.equal((await beginTemporaryOwnDeviceChoice(choiceScope, { expectedRevision: 0, digest: approval.digest, approval })).status, 'waiting');
  const queried = [];
  let temporaryOpens = 0;
  const tempBootstrap = Promise.withResolvers();
  const permanentBootstrap = Promise.withResolvers();
  const runtime = createFriendsOwnDeviceRelayRuntime({ ...input, withAccess: work => work(scope), mayRun: scope.requireCurrent,
    policy: { packetTTL: 1000, preKeyTTL: 2000 }, temporaryOwnDevice: {
      async acquireRelay(selection) {
        temporaryOpens++;
        assert.deepEqual(selection.expected, { authorityId: room.authorityId, relayId: room.relayId, generationId: room.generationId });
        assert.equal(selection.peerDeviceId, choiceScope.peerDeviceId);
        const lifetime = new AbortController();
        return { signal: lifetime.signal, release: () => lifetime.abort(),
          acquireCapability(role, options) {
            return options.approval.withCurrent(() => {
              queried.push(role);
              assert.equal(options.approval.digest, approval.digest);
              assert.equal(Boolean(options.localSignalProof), role === 'sender');
              return {};
            });
          } };
      },
    },
    async openWorker({ selection }) {
      if (selection.temporary) {
        const saved = await readTemporaryOwnDeviceSelection(choiceScope);
        assert.equal(saved.choice.status, 'active');
        assert.equal(selection.temporary.generationId, room.generationId);
        assert.equal(selection.route, undefined);
        tempBootstrap.resolve();
      } else {
        assert.deepEqual(selection.route, input.route);
        permanentBootstrap.resolve();
      }
      return { poll: async () => ({ status: 'ready' }), async close() {} };
    },
  });
  t.after(() => runtime.stop());
  runtime.wake();
  await tempBootstrap.promise;
  assert.deepEqual(queried, ['sender', 'recipient']);
  const roster = await readOwnDeviceRelayRoster({ ...input, scope });
  assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster,
    peerDeviceId: input.recipientDeviceId, expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 }), { status: 'selected' });
  runtime.wake(input.recipientDeviceId);
  await permanentBootstrap.promise;
  assert.equal(temporaryOpens, 2, 'permanent selection did not fall back to room transport');
});

test('own-device choice IPC binds the verified roster, admitted route, modal generation and one-shot local revision', async t => {
  const { input, admission, response, advance } = await fixture(t);
  const handlers = new Map();
  const event = {};
  const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId, signal: input.signal,
    requireCurrent: () => true };
  let action = () => true;
  let systemEpoch = 0;
  let focusEpoch = 0;
  let documents = 0;
  const capture = read => () => {
    const epoch = read();
    return () => { if (epoch !== read()) throw new Error('retired'); };
  };
  let changes = [];
  registerFriendsOwnDeviceRelayIPC({ ...input, ipcMain: { handle: (name, work) => handlers.set(name, work) },
    authorized: candidate => { if (candidate !== event) throw new Error('unauthorized'); },
    captureForeground: capture(() => focusEpoch), captureDocument: capture(() => documents),
    captureAccess: capture(() => systemEpoch), withSelectionAccess: work => work(scope), confirmChoice: preview => {
      assert.deepEqual(preview, { route: input.route, peerDeviceId: input.recipientDeviceId });
      return action();
    }, onChanged: peerId => changes.push(peerId), readStatus: () => 'awaiting-permission' });
  const list = (peerDeviceId = input.recipientDeviceId, head = response.rosterHead) =>
    handlers.get('friends-own-device-relay-list')(event, input.profileId, peerDeviceId, head, null);
  const apply = token => handlers.get('friends-own-device-relay-apply')(event, token);
  assert.deepEqual(await list(input.deviceId), { status: 'unavailable' });
  assert.deepEqual(await list('a'.repeat(64)), { status: 'unavailable' });
  assert.deepEqual(await list(input.recipientDeviceId, 'b'.repeat(64)), { status: 'unavailable' });
  await assert.rejects(handlers.get('friends-own-device-relay-list')({}, input.profileId), /unauthorized/);
  const initial = await list();
  assert.deepEqual(initial.choices.map(({ route, selected }) => ({ route, selected })), [{ route: input.route, selected: false }]);
  assert.equal(initial.phase, 'off');
  action = () => { systemEpoch++; return true; };
  assert.deepEqual(await apply(initial.choices[0].token), { status: 'locked' });
  assert.deepEqual(await readOwnDeviceRelayChoice(scope, input.recipientDeviceId), { route: null, revision: 0 });
  action = () => { documents++; return true; };
  assert.deepEqual(await apply((await list()).choices[0].token), { status: 'unavailable' });
  action = () => { focusEpoch++; return true; };
  const choose = (await list()).choices[0].token;
  assert.deepEqual(await apply(choose), { status: 'selected' });
  assert.deepEqual(await apply(choose), { status: 'unavailable' });
  assert.deepEqual(await readOwnDeviceRelayChoice(scope, input.recipientDeviceId), { route: input.route, revision: 1 });
  const selected = await list();
  assert.equal(selected.phase, 'awaiting-permission');
  assert.deepEqual(selected.selected, input.route);
  assert.equal(selected.choices[0].selected, true);
  assert.equal((await input.admissions.retire({ result: admission, expectedRevision: 1, requireCurrent: input.requireCurrent })).status, 'retired');
  assert.deepEqual(await apply(selected.choices[0].token), { status: 'unavailable' });
  const inactive = await list();
  assert.equal(inactive.selected, null);
  assert.equal(inactive.phase, 'unavailable');
  assert.deepEqual(inactive.choices, []);
  assert.deepEqual(await apply(inactive.clearToken), { status: 'cleared' });
  assert.deepEqual(await readOwnDeviceRelayChoice(scope, input.recipientDeviceId), { route: null, revision: 2 });
  assert.deepEqual(changes, [input.recipientDeviceId, input.recipientDeviceId]);
  advance(31_000);
  assert.deepEqual(await list(), { status: 'unavailable' });
});

test('the foreground runtime joins the cleared pair before opening another retained choice', async t => {
  const { input, response, secondPeerId } = await fixture(t);
  const controller = new AbortController();
  const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId, signal: controller.signal,
    requireCurrent: () => !controller.signal.aborted };
  const { changeOwnDeviceRelayChoice, readOwnDeviceRelayRoster } = await import('../electron/friends-own-device-relay-choice.cjs');
  const roster = await readOwnDeviceRelayRoster({ ...input, scope });
  assert.equal(roster.rosterHead, response.rosterHead);
  const choice = { route: input.route, expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 };
  const [first, second] = [input.recipientDeviceId, secondPeerId].sort();
  for (const peerDeviceId of [first, second]) {
    assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster, peerDeviceId, ...choice }),
      { status: 'selected' });
  }
  const started = Promise.withResolvers();
  const ended = Promise.withResolvers();
  const next = Promise.withResolvers();
  let calls = 0;
  let open = 0;
  const runtime = createFriendsOwnDeviceRelayRuntime({ ...input, withAccess: work => work(scope), mayRun: scope.requireCurrent,
    policy: { packetTTL: 1000, preKeyTTL: 2000 }, openWorker: async ({ selection, signal }) => {
      calls++;
      open++;
      assert.equal(open, 1, 'worker sockets cannot overlap between own-device pairs');
      assert.equal(selection.peerDeviceId, calls === 1 ? first : second);
      assert.deepEqual(selection.route, input.route);
      assert.equal(await selection.withCurrent(() => true), true);
      return { poll: async () => {
        (calls === 1 ? started : next).resolve(selection);
        if (!signal.aborted) await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }));
        return { status: 'unavailable' };
      }, async close() { open--; ended.resolve(); } };
    } });
  t.after(() => runtime.stop());
  runtime.wake();
  const active = await started.promise;
  assert.equal(calls, 1);
  assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster, peerDeviceId: first,
    expected: { revision: 1, route: input.route }, route: null }), { status: 'cleared' });
  assert.equal(await active.withCurrent(() => assert.fail('superseded choice reached guarded operation')), null);
  runtime.wake(first);
  await ended.promise;
  // The runtime's pacing timer is intentionally unreferenced in production.
  const watchdog = setTimeout(() => next.reject(new Error('the other selected pair never received a turn')), 2000);
  try { assert.equal((await next.promise).peerDeviceId, second); } finally { clearTimeout(watchdog); }
  controller.abort();
  await runtime.stop();
  assert.equal(open, 0);
  assert.equal(runtime.status({ ...scope, peerDeviceId: first, revision: 1 }), 'unavailable');
});

test('a deny then allow retires cached readiness and rechecks the same own-device choice', { timeout: 5000 }, async t => {
  const { input } = await fixture(t);
  const controller = new AbortController();
  const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId, signal: controller.signal,
    requireCurrent: () => !controller.signal.aborted };
  const { changeOwnDeviceRelayChoice, readOwnDeviceRelayRoster } = await import('../electron/friends-own-device-relay-choice.cjs');
  const roster = await readOwnDeviceRelayRoster({ ...input, scope });
  const peerDeviceId = input.recipientDeviceId;
  assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster, peerDeviceId, route: input.route,
    expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 }), { status: 'selected' });
  const checked = [Promise.withResolvers(), Promise.withResolvers()];
  let opened = 0;
  const runtime = createFriendsOwnDeviceRelayRuntime({ ...input, withAccess: work => work(scope), mayRun: scope.requireCurrent,
    policy: { packetTTL: 1000, preKeyTTL: 2000 }, openWorker: async ({ selection, signal }) => {
      assert.deepEqual(selection.route, input.route);
      const current = checked[opened++];
      return { poll: async () => ({ status: 'ready' }), async close() { current.resolve(signal); } };
    } });
  t.after(() => runtime.stop());
  const key = { ...scope, peerDeviceId, revision: 1 };
  runtime.wake();
  await checked[0].promise;
  assert.equal(runtime.status(key), 'ready');
  const policy = { ...scope, relayId: input.route.relayId };
  assert.equal(await changeFriendsRelayDenylist({ ...policy, denied: true }), 'updated');
  assert.equal(await changeFriendsRelayDenylist({ ...policy, denied: false }), 'updated');
  assert.equal(runtime.status(key), 'unavailable');
  runtime.wake();
  await checked[1].promise;
  assert.equal(runtime.status(key), 'ready');
  assert.deepEqual(await readOwnDeviceRelayChoice(scope, peerDeviceId), { route: input.route, revision: 1 });
});

test('bootstrap polling stays inside a short packet window without reopening the worker',
  { timeout: 5000 }, async t => {
    const { input, advance } = await fixture(t);
    const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId, signal: input.signal,
      requireCurrent: input.requireCurrent };
    const roster = await readOwnDeviceRelayRoster({ ...input, scope });
    const peerDeviceId = input.recipientDeviceId;
    assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster, peerDeviceId, route: input.route,
      expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 }), { status: 'selected' });
    const ready = Promise.withResolvers();
    let opened = 0, closed = 0, polls = 0;
    const runtime = createFriendsOwnDeviceRelayRuntime({ ...input, withAccess: work => work(scope), mayRun: scope.requireCurrent,
      policy: { packetTTL: 4000, preKeyTTL: 8000 }, openWorker: async () => {
        opened++;
        return { async poll() {
          polls++;
          if (polls === 3) return { status: 'ready' };
          setImmediate(() => advance(1000));
          return { status: polls === 1 ? 'awaiting-permission' : 'establishing' };
        }, close() { closed++; ready.resolve(); } };
      },
    });
    t.after(() => runtime.stop());
    runtime.wake();
    const watchdog = setTimeout(() => ready.reject(new Error('bootstrap did not finish in its packet window')), 2400);
    try { await ready.promise; } finally { clearTimeout(watchdog); }
    assert.equal(polls, 3);
    assert.equal(opened, 1);
    assert.equal(closed, 1);
    assert.equal(runtime.status({ ...scope, peerDeviceId, revision: 1 }), 'ready');
  });

test('ready presence revisits the shortest trusted window on the same live worker',
  { timeout: 5000 }, async t => {
    const { input, advance } = await fixture(t);
    const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId, signal: input.signal,
      requireCurrent: input.requireCurrent };
    const roster = await readOwnDeviceRelayRoster({ ...input, scope });
    assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster, peerDeviceId: input.recipientDeviceId, route: input.route,
      expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 }), { status: 'selected' });
    const secondPoll = Promise.withResolvers();
    let opened = 0, closed = 0, polls = 0;
    const runtime = createFriendsOwnDeviceRelayRuntime({ ...input, withAccess: work => work(scope), mayRun: scope.requireCurrent,
      policy: { packetTTL: 60_000, preKeyTTL: 60_000 },
      presence: { requestTTL: 8000, activityReports: { maxAgeMs: 6000, maxActivityAgeMs: 4000 } },
      openWorker: async ({ retainReadyChannels }) => {
        assert.equal(retainReadyChannels, true);
        opened++;
        return { async poll() {
          if (++polls === 1) setImmediate(() => advance(1000));
          if (polls === 2) secondPoll.resolve();
          return { status: 'ready' };
        }, close() { closed++; } };
      },
    });
    t.after(() => runtime.stop());
    runtime.wake();
    await secondPoll.promise;
    assert.equal(opened, 1, 'ready publisher work retains its live worker between polls');
    assert.equal(closed, 0);
    await runtime.stop();
    assert.equal(closed, 1);
  });

test('publisher preflight holds two receiver authorities without workers and verifies choices under one protected reader',
  { timeout: 5000 }, async t => {
    const { input, response, secondPeerId, secondPeerProof } = await fixture(t);
    const scope = { storage: input.storage, profileId: input.profileId, localDeviceId: input.deviceId, signal: input.signal,
      requireCurrent: input.requireCurrent };
    const roster = await readOwnDeviceRelayRoster({ ...input, scope });
    for (const peerDeviceId of [input.recipientDeviceId, secondPeerId]) {
      assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster, peerDeviceId, route: input.route,
        expected: { revision: 0, route: null }, expectedAdmissionRevision: 1 }), { status: 'selected' });
    }
    let queries = 0;
    const runtime = createFriendsOwnDeviceRelayRuntime({ ...input, withAccess: work => work(scope), mayRun: scope.requireCurrent,
      policy: { packetTTL: 1000, preKeyTTL: 2000 }, presence: { activityReports: { maxAgeMs: 2000 } },
      openWorker: () => assert.fail('projection opened a bootstrap worker'),
      queryPresencePermission({ authority, senderDeviceId, recipientDeviceId, role, localSignalProof, publishIdentity }) {
        assert.equal(role, 'recipient');
        assert.equal(recipientDeviceId, input.deviceId);
        assert.equal(publishIdentity, false);
        assert.equal(localSignalProof, false);
        queries++;
        return authority.withCurrent(() => ({ ...response,
          peerSignalProof: senderDeviceId === secondPeerId ? secondPeerProof : response.peerSignalProof }));
      },
    });
    t.after(() => runtime.stop());
    const projection = await runtime.preparePresenceProjection(scope);
    assert.equal(queries, 2);
    assert.equal(projection.capabilities.length, 2);
    assert.equal(projection.profileKey, roster.rosterScope.pinnedRoot);
    assert.deepEqual(projection.roster, roster.proof);
    const read = head => input.rosters.useCurrentDevice({ ...roster.rosterScope, proof: roster.proof,
      deviceId: input.deviceId, nowMs: input.clock() }, () => scope.storage.transaction(tx => projection.readCapabilities(tx, head)));
    assert.deepEqual(await read(roster.rosterHead), projection.capabilities);
    assert.equal(await read('a'.repeat(64)), null);
    assert.deepEqual(await changeOwnDeviceRelayChoice({ ...input, scope, roster, peerDeviceId: secondPeerId,
      expected: { revision: 1, route: input.route }, route: null }), { status: 'cleared' });
    assert.deepEqual((await read(roster.rosterHead)).map(cap => cap.context.senderDeviceId), [input.recipientDeviceId]);
    assert.equal(await changeFriendsRelayDenylist({ ...scope, relayId: input.route.relayId, denied: true }), 'updated');
    assert.equal(await changeFriendsRelayDenylist({ ...scope, relayId: input.route.relayId, denied: false }), 'updated');
    assert.deepEqual(await read(roster.rosterHead), [], 'an old permission stays withdrawn even when the relay is allowed again');
    await runtime.stop();
    assert.equal(projection.current(), false);
    assert.equal(await read(roster.rosterHead), null);
  });
