'use strict';

const assert = require('node:assert/strict');
const { createPrivateKey } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { MembershipClient } = require('../electron/membership-client.cjs');
const { membershipTransport } = require('../electron/membership-transport.cjs');
const { FriendsDeviceIdentity, friendsDeviceCredentialSlot, encodeFriendsDeviceCredential } =
  require('../electron/friends-device-identity.cjs');
const { permanentOwnDevicePairDigest } = require('../electron/friends-permanent-own-device-pair.cjs');
const { createPinnedFixtureFetch } = require('../scripts/protected-fixture-fetch.cjs');

const data = JSON.parse(readFileSync(0, 'utf8'));
const electron = process.versions.electron ? require('electron') : undefined;
if (electron) {
  electron.app.setPath('userData', data.fixtureDirectory);
  electron.app.commandLine.appendSwitch('disable-background-networking');
  electron.app.disableHardwareAcceleration();
}
Date.now = () => data.nowMs;

async function exercise() {
  if (electron) await electron.app.whenReady();
  const pinnedFetch = electron ? membershipTransport(electron.session, (...args) => electron.net.fetch(...args)) :
    createPinnedFixtureFetch(data.base, data.certificate);
  let issueRequests = 0;
  const fetcher = async (address, options) => {
    const response = await pinnedFetch(address, options);
    if (new URL(address).pathname.endsWith('/own-device-pairs/issue') && ++issueRequests === 1) {
      assert.equal(response.status, 200);
      await response.arrayBuffer();
      throw new Error('fixture lost the committed issue response');
    }
    return response;
  };
  const client = new MembershipClient({ credentials: {
    load: async slot => slot === 'pawtalk:identity:v2' ? JSON.stringify(data.credentials) : null,
  }, fetcher });
  client.pinnedMembershipTransport = async () => ({ base: data.base, fingerprint: data.fingerprint });
  const connection = await client.openProtectedRuntimeSession(data.serverId, data.cutoverDigest);
  const reviewAccess = await client.readProtectedRelayOperator(connection, () => true);
  const terms = { relayId: reviewAccess.relayId, generationId: reviewAccess.generationId, profileId: data.profileId,
    deviceIds: data.deviceIds, category: 'shared-unpin', rosterHead: data.rosterHead, grantId: data.grantId,
    nonce: 'a'.repeat(64), permissionRevisions: [0, 0], expiresAtMs: data.nowMs + 120_000, confirmUntilMs: data.nowMs + 30_000 };
  const reviewedDigest = permanentOwnDevicePairDigest(terms);
  const confirmations = [];
  for (const [index, seed] of data.deviceSeeds.entries()) {
    const privateKey = createPrivateKey({ format: 'der', type: 'pkcs8',
      key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seed, 'hex')]) });
    const stored = encodeFriendsDeviceCredential(data.profileId, privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url'));
    const devices = new FriendsDeviceIdentity({ friendsIdentity: { async get() { return { profileId: terms.profileId }; } },
      credentials: { async load(slot) { return slot === friendsDeviceCredentialSlot(terms.profileId) ? stored : null; } } });
    const expected = { ...terms, deviceId: data.deviceIds[index], peerDeviceId: data.deviceIds[1 - index] };
    confirmations.push(await devices.signPermanentOwnDeviceConfirmation({ terms, expected, reviewedDigest,
      withCurrent: work => work(() => true) }));
  }
  const issue = { kind: 'issue', openedAtMs: data.nowMs, validUntilMs: data.nowMs + 20_000, terms, reviewedDigest, confirmations };
  const approvalRequest = { operationId: '4'.repeat(64), requireCurrent: () => true, signal: new AbortController().signal };
  await assert.rejects(client.changeProtectedRelayOwnDevicePair(connection, reviewAccess, issue, approvalRequest),
    /lost the committed issue response/);
  const issued = await client.changeProtectedRelayOwnDevicePair(connection, reviewAccess, issue, approvalRequest);
  assert.equal(issued.approvalDigest, reviewedDigest);
  assert.equal(issued.revoked, false);
  assert.deepEqual(issued.revisions, [1, 1]);
  assert.equal(issueRequests, 2);

  const revokeAccess = await client.readProtectedRelayOperator(connection, () => true);
  const revoke = { kind: 'revoke', openedAtMs: data.nowMs, validUntilMs: data.nowMs + 20_000, profileId: terms.profileId,
    deviceIds: terms.deviceIds, permissionRevisions: issued.revisions, approvalDigest: issued.approvalDigest, expiresAtMs: issued.expiresAtMs };
  const revoked = await client.changeProtectedRelayOwnDevicePair(connection, revokeAccess, revoke,
    { ...approvalRequest, operationId: '5'.repeat(64) });
  assert.equal(revoked.revoked, true);
  assert.deepEqual(revoked.revisions, [2, 2]);
  await assert.rejects(client.changeProtectedRelayOwnDevicePair(connection, reviewAccess, issue, approvalRequest),
    { code: 'RELAY_OPERATOR_HEAD_CHANGED' });
  assert.equal(issueRequests, 2);
  console.log('PASS protected permanent own-device pair over pinned Go HTTPS');
}

exercise().then(() => { if (electron) electron.app.exit(0); }, error => {
  console.error(error.stack);
  if (electron) electron.app.exit(1);
  else process.exitCode = 1;
});
