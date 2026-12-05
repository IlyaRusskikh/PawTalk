'use strict';

const assert = require('node:assert/strict');
const { mkdirSync, readFileSync } = require('node:fs');
const { join } = require('node:path');
const { MembershipClient } = require('../electron/membership-client.cjs');
const { membershipTransport } = require('../electron/membership-transport.cjs');
const { createProtectedRelayOperatorActions } = require('../electron/protected-relay-operator-ipc.cjs');
const { registerFriendsRelayInvitationIPC } = require('../electron/friends-relay-invitation-ipc.cjs');
const { redeemRelayInvitation } = require('../electron/friends-relay-invitation-transport.cjs');
const { publishCurrentFriendsRoster } = require('../electron/friends-native-roster-publication.cjs');
const { decodeRelayInvitation, encodeRelayInvitation } = require('../electron/relay-admission-invitation-wire.cjs');
const { changeFriendsRelayDenylist } = require('../electron/friends-relay-policy.cjs');
const { CredentialStore } = require('../electron/credentials.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { FriendsRelayAdmissions } = require('../electron/friends-relay-admissions.cjs');
const { createPinnedFixtureFetch } = require('../scripts/protected-fixture-fetch.cjs');
const { fixtureProtector, fixtureAdmissionStorage, fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');

async function run(input, electron) {
  const approvedOrigin = 'https://relay.pawtalk.net:' + new URL(input.origin).port;
  const clock = () => input.nowMs;
  const fetchPinned = electron ? membershipTransport(electron.session, (...args) => electron.net.fetch(...args))
    : createPinnedFixtureFetch(input.origin, input.certPem);
  const member = new MembershipClient({
    credentials: { async load(key) { return key === 'pawtalk:identity:v2' ? JSON.stringify(input.credentials) : null; } },
    fetcher(address, options) {
      const expected = new URL(address);
      assert.equal(expected.origin, approvedOrigin);
      assert.equal(expected.search, '');
      return fetchPinned(electron ? address : new URL(expected.pathname, input.origin).href, options);
    },
  });
  member.pinnedMembershipTransport = async () => ({ base: approvedOrigin, fingerprint: input.fingerprint });
  const connection = await member.openProtectedRuntimeSession(input.serverId, input.cutoverDigest);
  let clipboard;
  const actions = createProtectedRelayOperatorActions({ client: member, getConnection: () => connection,
    authorize() {}, copyInvite(code) { clipboard = code; } });
  const call = (action, fields = {}) => actions['relay.operator.' + action]({ serverId: input.serverId, ...fields }, {});
  const { viewId, ...access } = await call('access');
  assert.match(viewId, /^[0-9a-f]{32}$/);
  assert.deepEqual(access, { canList: false, canManageInvites: true, canViewHealth: true });

  const credentialKey = Buffer.from(input.fixtureKey, 'base64');
  try {
    const credentials = new CredentialStore(join(input.fixtureDirectory, 'recipient'), fixtureProtector(credentialKey));
    const identity = new FriendsIdentity(credentials);
    const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
    const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
    const { profileId } = await identity.create();
    const initialized = await identity.initializeLocalRoster({ expectedProfileId: profileId, devices, rosters, clock,
      requireCurrent: () => true, expiresAtMs: clock() + 45_000, writerValidUntilMs: clock() + 60_000 });
    assert.equal(initialized.status, 'ready');
    const { deviceId } = await devices.get(profileId);
    const storage = fixtureAdmissionStorage(credentials);
    const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
    const fixture = fixtureTLS(input, approvedOrigin, input.fingerprint, { pinOnly: Boolean(electron) });
    let dials = 0;
    const openTLS = (...args) => { dials++; return fixture(...args); };
    const handlers = new Map();
    let approved = false;
    let loseResponse = false;
    const clear = registerFriendsRelayInvitationIPC({
      ipcMain: { handle(name, handler) { handlers.set(name, handler); } },
      authorized(event) { assert.equal(event.authorized, true); },
      captureForeground: () => () => {},
      captureDocument: () => () => {},
      withSelectionAccess: work => work({ storage, profileId, localDeviceId: deviceId, requireCurrent: () => true }),
      identity, devices, rosters, clock,
      confirmInvitation({ route }) { assert.equal(route.origin, approvedOrigin); return approved; },
      async redeem(options) {
        const reply = await redeemRelayInvitation({ ...options, openTLS });
        if (loseResponse) { loseResponse = false; throw new Error('fixture response lost'); }
        return reply;
      },
      publish: options => publishCurrentFriendsRoster({ ...options, openTLS }),
    });
    const preview = code => handlers.get('friends-relay-invitation-preview')({ authorized: true }, code);
    const apply = token => handlers.get('friends-relay-invitation-apply')({ authorized: true }, token);
    const createReview = async () => {
      const current = await call('invites.list');
      return call('invites.preview', { pageId: current.pageId, kind: 'create', profileId,
        expiresAtMs: clock() + 50_000, grantExpiresAtMs: clock() + 120_000 });
    };
    const cancelled = await createReview();
    await call('invites.cancel', { previewId: cancelled.previewId });
    await assert.rejects(call('invites.commit', { previewId: cancelled.previewId }), { code: 'RELAY_PREVIEW_EXPIRED' });
    assert.equal(clipboard, undefined);
    const review = await createReview();
    assert.deepEqual(await call('invites.commit', { previewId: review.previewId }), { kind: 'create' });
    const carrier = decodeRelayInvitation(clipboard);
    assert.ok(carrier && carrier.inviteId === review.inviteId && carrier.profileId === profileId);
    assert.ok(!JSON.stringify(review).includes(carrier.token));
    const code = clipboard;
    const initial = await preview(code);
    assert.equal(initial.status, 'ready');
    assert.equal(dials, 0);
    assert.ok(!JSON.stringify(initial).includes(carrier.token));
    assert.deepEqual(await apply(initial.token), { status: 'cancelled' });
    assert.equal(dials, 0);
    approved = true;
    const old = await preview(code);
    assert.equal(await changeFriendsRelayDenylist({ storage, profileId, relayId: input.relayId, denied: true,
      requireCurrent: () => true }), 'updated');
    assert.equal(await changeFriendsRelayDenylist({ storage, profileId, relayId: input.relayId, denied: false,
      requireCurrent: () => true }), 'updated');
    assert.deepEqual(await apply(old.token), { status: 'unavailable' });
    assert.equal(dials, 0);
    const wrongTarget = await preview(encodeRelayInvitation({ ...carrier, profileId: '1'.repeat(64) }));
    assert.deepEqual(wrongTarget, { status: 'unavailable' });
    assert.equal(dials, 0);
    loseResponse = true;
    assert.deepEqual(await apply((await preview(code)).token), { status: 'unavailable' });
    assert.equal(dials, 1);
    assert.equal((await admissions.read({ relayId: input.relayId, deviceId })).result, null);
    assert.deepEqual(await apply((await preview(code)).token), { status: 'admitted' });
    assert.equal(dials, 3);
    const saved = await admissions.read({ relayId: input.relayId, deviceId });
    assert.equal(saved.result.grantId, review.inviteId);
    assert.equal(saved.result.fingerprint, input.fingerprint);
    assert.equal(saved.result.expiresAtMs, carrier.grantExpiresAtMs);
    assert.deepEqual(await apply((await preview(code)).token), { status: 'already-admitted' });
    assert.equal(dials, 3);
    const revoked = await createReview();
    await call('invites.commit', { previewId: revoked.previewId });
    const list = await call('invites.list');
    const row = list.entries.find(entry => entry.inviteId === revoked.inviteId);
    const revoke = await call('invites.preview', { pageId: list.pageId, kind: 'revoke', profileId, inviteId: row.inviteId });
    assert.deepEqual(await call('invites.commit', { previewId: revoke.previewId }), { kind: 'revoke' });
    assert.deepEqual(new Set((await call('invites.list')).entries.map(entry => entry.state)), new Set([1, 2]));
    clear();
  } finally {
    credentialKey.fill(0);
  }
}

const input = JSON.parse(readFileSync(0, 'utf8'));
const electron = process.versions.electron ? require('electron') : undefined;
if (electron) {
  const directory = join(input.fixtureDirectory, 'electron');
  mkdirSync(directory);
  electron.app.setPath('userData', directory);
  electron.app.disableHardwareAcceleration();
  electron.app.commandLine.appendSwitch('disable-background-networking');
  electron.app.commandLine.appendSwitch('no-proxy-server');
  electron.app.commandLine.appendSwitch('host-resolver-rules', 'MAP relay.pawtalk.net 127.0.0.1');
}
Promise.resolve(electron?.app.whenReady()).then(() => run(input, electron)).then(() => {
  console.log('PASS Relay invitation protected HTTPS (' + (electron ? 'Electron ' + process.versions.electron : 'Node ' + process.versions.node) + ')');
  electron?.app.exit(0);
}, error => {
  console.error(error);
  if (electron) electron.app.exit(1); else process.exitCode = 1;
});
