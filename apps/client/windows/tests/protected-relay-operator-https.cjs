const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { MembershipClient } = require('../electron/membership-client.cjs');
const { membershipTransport } = require('../electron/membership-transport.cjs');
const { createProtectedRelayOperatorActions } = require('../electron/protected-relay-operator-ipc.cjs');
const { createPinnedFixtureFetch } = require('../scripts/protected-fixture-fetch.cjs');

const data = JSON.parse(readFileSync(0, 'utf8'));
// The Go fixture moves across an audit window without waiting on wall time.
assert.ok(Number.isSafeInteger(data.clockMs) && data.clockMs > 0);
Date.now = () => data.clockMs;
const electron = process.versions.electron ? require('electron') : undefined;
if (electron) {
  electron.app.setPath('userData', join(data.fixtureDirectory, data.mode));
  electron.app.commandLine.appendSwitch('disable-background-networking');
  electron.app.disableHardwareAcceleration();
}

async function run() {
  if (electron) await electron.app.whenReady();
  const fetcher = electron ? membershipTransport(electron.session, (...args) => electron.net.fetch(...args)) :
    createPinnedFixtureFetch(data.base, data.certificate);
  const client = new MembershipClient({ credentials: {
    load: async key => key === 'pawtalk:identity:v2' ? JSON.stringify(data.credentials) : undefined,
  }, fetcher });
  client.pinnedMembershipTransport = async () => ({ base: data.base, fingerprint: data.fingerprint });
  const connection = await client.openProtectedRuntimeSession(data.serverId, data.cutoverDigest);
  const actions = createProtectedRelayOperatorActions({ client, getConnection: () => connection, authorize() {} });
  const call = (action, input = {}) => actions['relay.operator.' + action]({ serverId: data.serverId, ...input }, {});
  async function checkAccess(expected) {
    const { viewId, ...projection } = await call('access');
    assert.match(viewId, /^[0-9a-f]{32}$/);
    assert.deepEqual(projection, expected);
  }
  if (data.mode === 'denied') {
    assert.equal(await call('access'), null);
    await assert.rejects(call('list'), { code: 'RELAY_OPERATOR_DENIED' });
  } else if (data.mode === 'observe-view') {
    await checkAccess({ canList: false, canViewHealth: true });
    await assert.rejects(call('grantPolicy.read'), { code: 'RELAY_OPERATOR_DENIED' });
    const health = await call('health');
    assert.deepEqual(health.metrics.profiles, { value: 1, limit: 4 });
    assert.deepEqual(health.metrics.externalProfiles, { value: 1, limit: 4 });
    assert.equal(health.diskPressure, 'low');
    assert.equal(health.brokerObservation, 'unknown');
    assert.equal(health.metrics.queueBytes, undefined);
    assert.equal(Object.hasOwn(health, 'disk'), false);
    assert.equal(Object.hasOwn(health, 'head'), false);
    await assert.rejects(call('audit'), { code: 'RELAY_OPERATOR_DENIED' });
    await assert.rejects(call('list'), { code: 'RELAY_OPERATOR_DENIED' });
  } else if (data.mode === 'observe-audit') {
    await checkAccess({ canList: false, canViewHealth: true, canViewAudit: true });
    const audit = await call('audit');
    assert.equal(audit.windows.length, 2);
    assert.equal(audit.windows[1].partial, true);
    assert.equal(audit.windows[0].counts.grantIssued, 1);
    assert.equal(audit.windows[0].counts.grantRevoked, 2);
    assert.ok(audit.windows[0].startMs < audit.observedAtMs);
    assert.ok(!JSON.stringify(audit).includes(data.profileId));
    assert.ok(!JSON.stringify(audit).includes(data.grantId));
    await assert.rejects(call('list'), { code: 'RELAY_OPERATOR_DENIED' });
  } else if (data.mode === 'profile-unmeasured') {
    await assert.rejects(call('grantPolicy.read'), { code: 'RELAY_OPERATOR_DENIED' });
    const page = await call('list');
    assert.equal(page.canReadProfileDetails, true);
    const actual = await call('profileDetails', { pageId: page.pageId, profileId: data.profileId });
    assert.deepEqual(Object.keys(actual).sort(), ['connections', 'observedAtMs', 'profileId']);
    assert.equal(actual.connections, 0);
    assert.equal(actual.profileId, data.profileId);
  } else if (data.mode === 'grant-policy') {
    await checkAccess({ canList: false, canManageGrantPolicy: true, canViewHealth: true });
    await assert.rejects(call('list'), { code: 'RELAY_OPERATOR_DENIED' });
    const policy = await call('grantPolicy.read');
    assert.deepEqual(Object.keys(policy).sort(), ['configuredMaxGrantLifetimeMs', 'effectiveMaxGrantLifetimeMs', 'hostMaxGrantLifetimeMs', 'viewId']);
    assert.equal(policy.configuredMaxGrantLifetimeMs, 0);
    assert.equal(policy.effectiveMaxGrantLifetimeMs, policy.hostMaxGrantLifetimeMs);
    const preview = await call('grantPolicy.preview', { viewId: policy.viewId, maxGrantLifetimeMs: data.maxGrantLifetimeMs });
    assert.deepEqual(Object.keys(preview).sort(), ['configuredMaxGrantLifetimeMs', 'maxGrantLifetimeMs', 'previewId']);
    await call('grantPolicy.commit', { previewId: preview.previewId });
    await assert.rejects(call('grantPolicy.commit', { previewId: preview.previewId }), { code: 'RELAY_PREVIEW_EXPIRED' });
    const current = await call('grantPolicy.read');
    assert.equal(current.configuredMaxGrantLifetimeMs, data.maxGrantLifetimeMs);
    assert.equal(current.effectiveMaxGrantLifetimeMs, data.maxGrantLifetimeMs);
  } else {
    await checkAccess({ canList: true, canViewHealth: true });
    const page = await call('list');
    assert.equal(page.canEdit, true);
    assert.equal(page.entries.length, 1);
    assert.equal(page.entries[0].expiresAtMs, data.beforeMs);
    const observed = await call('profileDetails', { pageId: page.pageId, profileId: data.profileId });
    assert.deepEqual(Object.keys(observed).sort(), ['connections', 'deviceCount', 'lastActivityAtMs', 'observedAtMs', 'profileId']);
    assert.equal(observed.deviceCount, 1);
    assert.equal(observed.connections, 0);
    assert.equal(observed.lastActivityAtMs, data.activityAtMs);
    const target = { pageId: page.pageId, profileId: data.profileId, grantId: data.grantId, expiresAtMs: data.afterMs };
    const preview = await call('previewExpiry', target);
    await call('cancelExpiry', { previewId: preview.previewId });
    await assert.rejects(call('commitExpiry', { previewId: preview.previewId }), { code: 'RELAY_PREVIEW_EXPIRED' });
    const confirmed = await call('previewExpiry', target);
    assert.deepEqual(await call('commitExpiry', { previewId: confirmed.previewId }), { expiresAtMs: data.afterMs });
    await assert.rejects(call('commitExpiry', { previewId: confirmed.previewId }), { code: 'RELAY_PREVIEW_EXPIRED' });
    const afterExpiry = await call('list');
    assert.equal(afterExpiry.entries[0].expiresAtMs, data.afterMs);
    const mutate = async (current, kind, fields = {}) => {
      assert.equal(current.canMutate, true);
      const review = await call('previewAction', { pageId: current.pageId, profileId: data.profileId, kind, ...fields });
      assert.equal(review.profileId, data.profileId);
      assert.equal(review.kind, kind);
      assert.deepEqual(await call('commitAction', { previewId: review.previewId }), { kind });
      await assert.rejects(call('commitAction', { previewId: review.previewId }), { code: 'RELAY_PREVIEW_EXPIRED' });
      return review;
    };
    const issued = await mutate(afterExpiry, 'issue', { expiresAtMs: data.afterMs });
    assert.match(issued.grantId, /^[0-9a-f]{64}$/);
    assert.notEqual(issued.grantId, data.grantId);
    const beforeRevoke = await call('list');
    assert.deepEqual(new Set(beforeRevoke.entries.map(({ grantId }) => grantId)), new Set([issued.grantId, data.grantId]));
    await mutate(beforeRevoke, 'revoke', { grantId: data.grantId });
    const remaining = await call('list');
    assert.deepEqual(remaining.entries.map(({ grantId }) => grantId), [issued.grantId]);
    await mutate(remaining, 'ban');
    const banned = await call('list');
    assert.deepEqual(banned.entries, []);
    assert.deepEqual(await call('profileStatus', { pageId: banned.pageId, profileId: data.profileId }), { profileId: data.profileId, banned: true });
    await assert.rejects(call('previewAction', { pageId: banned.pageId, profileId: data.profileId, kind: 'issue', expiresAtMs: data.afterMs }),
      { code: 'RELAY_PROFILE_BANNED' });
    await mutate(banned, 'lift');
    const lifted = await call('list');
    assert.deepEqual(lifted.entries, []);
    await assert.rejects(call('profileDetails', { pageId: lifted.pageId, profileId: data.profileId }), { code: 'RELAY_OPERATOR_DENIED' });
    assert.deepEqual(await call('profileStatus', { pageId: lifted.pageId, profileId: data.profileId }), { profileId: data.profileId, banned: false });
  }
  console.log(`PASS Relay operator protected HTTPS ${data.mode} (${electron ? 'Electron ' + process.versions.electron : 'Node ' + process.versions.node})`);
}

run().then(() => { electron?.app.exit(0); }, error => {
  console.error(error);
  if (electron) electron.app.exit(1); else process.exitCode = 1;
});
