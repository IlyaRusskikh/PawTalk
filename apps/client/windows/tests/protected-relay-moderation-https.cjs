const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { MembershipClient } = require('../electron/membership-client.cjs');
const { membershipTransport } = require('../electron/membership-transport.cjs');
const { createProtectedRelayModeration } = require('../electron/protected-relay-moderation.cjs');
const { createPinnedFixtureFetch } = require('../scripts/protected-fixture-fetch.cjs');

const data = JSON.parse(readFileSync(0, 'utf8'));
const electron = process.versions.electron ? require('electron') : undefined;
if (electron) {
  electron.app.setPath('userData', data.fixtureDirectory);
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
  const result = await client.changeProtectedMembership(connection, 'ban', data.target, {
    reason: 'Local joined moderation fixture', offerRelay: true,
  });
  assert.match(result.relayOffer, /^[0-9a-f]{64}$/);
  const current = () => true;
  const moderation = createProtectedRelayModeration(client);
  const preview = await moderation.prepare(connection, result.relayOffer, current);
  assert.deepEqual(Object.keys(preview), ['previewId']);
  const access = await client.readProtectedRelayOperator(connection, current);
  const grants = await client.listProtectedRelayGrants(connection, access, '', current);
  assert.deepEqual(grants.entries.map(({ profileId, grantId }) => [profileId, grantId]), [[data.profileId, data.grantId]]);
  await moderation.confirm(connection, preview.previewId, current);
  const next = await client.readProtectedRelayOperator(connection, current);
  assert.deepEqual((await client.listProtectedRelayGrants(connection, next, '', current)).entries, []);
  await assert.rejects(moderation.confirm(connection, preview.previewId, current), { code: 'RELAY_PREVIEW_EXPIRED' });
  console.log(`PASS qualified Relay moderation offer (${electron ? 'Electron ' + process.versions.electron : 'Node ' + process.versions.node})`);
}

run().then(() => { electron?.app.exit(0); }, error => {
  console.error(error);
  if (electron) electron.app.exit(1);
  else process.exitCode = 1;
});
