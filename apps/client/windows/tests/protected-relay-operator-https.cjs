const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { MembershipClient } = require('../electron/membership-client.cjs');
const { membershipTransport } = require('../electron/membership-transport.cjs');
const { createProtectedRelayOperatorActions } = require('../electron/protected-relay-operator-ipc.cjs');
const { createPinnedFixtureFetch } = require('../scripts/protected-fixture-fetch.cjs');

const data = JSON.parse(readFileSync(0, 'utf8'));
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
  if (data.mode === 'denied') {
    assert.equal(await call('access'), null);
    await assert.rejects(call('list'), { code: 'RELAY_OPERATOR_DENIED' });
  } else {
    assert.deepEqual(await call('access'), { canList: true });
    const page = await call('list');
    assert.equal(page.canEdit, true);
    assert.equal(page.entries.length, 1);
    assert.equal(page.entries[0].expiresAtMs, data.beforeMs);
    const target = { pageId: page.pageId, profileId: data.profileId, grantId: data.grantId, expiresAtMs: data.afterMs };
    const preview = await call('previewExpiry', target);
    await call('cancelExpiry', { previewId: preview.previewId });
    await assert.rejects(call('commitExpiry', { previewId: preview.previewId }), { code: 'RELAY_PREVIEW_EXPIRED' });
    const confirmed = await call('previewExpiry', target);
    assert.deepEqual(await call('commitExpiry', { previewId: confirmed.previewId }), { expiresAtMs: data.afterMs });
    await assert.rejects(call('commitExpiry', { previewId: confirmed.previewId }), { code: 'RELAY_PREVIEW_EXPIRED' });
    assert.equal((await call('list')).entries[0].expiresAtMs, data.afterMs);
  }
  console.log(`PASS Relay operator protected HTTPS ${data.mode} (${electron ? 'Electron ' + process.versions.electron : 'Node ' + process.versions.node})`);
}

run().then(() => { electron?.app.exit(0); }, error => {
  console.error(error);
  if (electron) electron.app.exit(1); else process.exitCode = 1;
});
