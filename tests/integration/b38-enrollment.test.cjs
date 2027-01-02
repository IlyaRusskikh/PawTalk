'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { mkdtempSync, readFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { credentialsAt, retryExplicitEnrollmentUnavailable, withTemporaryRelayAddress,
  qaRosterWindow, friendsDevice, prepare, main } = require('./b38-enrollment.cjs');
const { FriendsIdentity } = require('../../apps/client/windows/electron/friends-identity.cjs');
const { DMRosterReader } = require('../../apps/client/windows/electron/dm-roster-reader.cjs');
const { DMRosterCheckpointStore } = require('../../apps/client/windows/electron/dm-roster-checkpoint-store.cjs');

const serverId = 'a'.repeat(32);

test('fixture credentials persist and never emit secret values', async () => {
  const file = join(mkdtempSync(join(tmpdir(), 'pawtalk-b38-')), 'guest.json');
  const credentials = credentialsAt(file);
  assert.equal(await credentials.load('private'), null);
  await credentials.save('private', 'secret');
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).private, 'secret');
  assert.equal(await credentialsAt(file).load('private'), 'secret');
});

test('real Friends root, device, and signed roster persist without changing IDs on retry', async () => {
  const file = join(mkdtempSync(join(tmpdir(), 'pawtalk-b38-friends-')), 'client.json');
  const started = Date.now();
  const first = await friendsDevice(credentialsAt(file));
  const second = await friendsDevice(credentialsAt(file));
  assert.deepEqual(first, second);
  for (const value of Object.values(first)) assert.match(value, /^[a-f0-9]{64}$/);
  const saved = readFileSync(file, 'utf8');
  assert.ok(saved.includes('pawtalk:friends:root:v1'));
  assert.ok(!JSON.stringify(first).includes('privateKey'));
  const credentials = credentialsAt(file);
  const root = await new FriendsIdentity(credentials).get();
  const roster = await new DMRosterReader(new DMRosterCheckpointStore(credentials)).readStoredProof({
    localProfileId: first.friendsProfileId, pinnedRoot: root.profileKey,
    deviceId: first.friendsDeviceId, nowMs: Date.now(),
  });
  assert.ok(roster.record.expiresAtMs > started + 30_000);
  assert.ok(roster.record.expiresAtMs < started + 60_000,
    'fixture roster must fit the exact one-minute Host capacity publication window');
});

test('stock QA roster uses the exact production 30/40-minute lifetime and rejects arbitrary windows', async () => {
  assert.deepEqual(qaRosterWindow(), { rosterLifetimeMs: 59_000, writerLifetimeMs: 90_000 });
  assert.deepEqual(qaRosterWindow({ rosterWindow: 'stock' }),
    { rosterLifetimeMs: 30 * 60_000, writerLifetimeMs: 40 * 60_000 });
  assert.throws(() => qaRosterWindow({ rosterWindow: 'longer' }));
  const file = join(mkdtempSync(join(tmpdir(), 'pawtalk-b38-stock-')), 'client.json');
  const started = Date.now();
  const device = await friendsDevice(credentialsAt(file), { rosterWindow: 'stock' });
  const credentials = credentialsAt(file);
  const root = await new FriendsIdentity(credentials).get();
  const roster = await new DMRosterReader(new DMRosterCheckpointStore(credentials)).readStoredProof({
    localProfileId: device.friendsProfileId, pinnedRoot: root.profileKey,
    deviceId: device.friendsDeviceId, nowMs: Date.now(),
  });
  assert.ok(roster.record.expiresAtMs > started + 30 * 60_000 - 1000);
  assert.ok(roster.record.expiresAtMs <= Date.now() + 30 * 60_000);
  assert.ok(roster.approval.validUntilMs > started + 40 * 60_000 - 1000);
});

test('prepare uses protected invite, preserves separate exact Community devices, and is idempotent', async () => {
  let admitted = false;
  let invitations = 0;
  const ownerFile = '/owner.json', guestFile = '/guest.json';
  const owner = {
    identity: async () => ({ profileId: 'owner-profile', deviceId: 'owner-device' }),
    openStoredProtectedRuntime: async id => ({ serverId: id, profileId: 'owner-profile' }),
    createProtectedInvite: async (_connection, options) => {
      assert.deepEqual(options, { maxUses: 1 });
      invitations++;
      return { link: 'private-invitation-token' };
    },
  };
  const guest = {
    registry: async () => admitted ? [{ serverId }] : [],
    redeemProtectedInvite: async link => {
      assert.equal(link, 'private-invitation-token');
      admitted = true;
      return { profileId: 'guest-profile', deviceId: 'guest-device' };
    },
    openStoredProtectedRuntime: async id => ({ serverId: id, profileId: 'guest-profile' }),
    identity: async () => ({ profileId: 'guest-profile', deviceId: 'guest-device' }),
  };
  const factory = path => ({ client: path === ownerFile ? owner : guest });
  const input = { ownerFile, guestFile, serverId };
  const expected = { first: { communityProfileId: 'owner-profile', communityDeviceId: 'owner-device' },
    second: { communityProfileId: 'guest-profile', communityDeviceId: 'guest-device' } };
  assert.deepEqual(await prepare(input, factory), expected);
  assert.deepEqual(await prepare(input, factory), expected);
  assert.equal(invitations, 1);
  assert.ok(!JSON.stringify(expected).includes('private-invitation-token'));
});

test('prepare rejects a guest profile identical to owner and refuses unsupported phases', async () => {
  const identity = async () => ({ profileId: 'same', deviceId: 'same-device' });
  const factory = path => ({ client: path === '/owner.json'
    ? { identity, openStoredProtectedRuntime: async () => ({ serverId, profileId: 'same' }),
      createProtectedInvite: async () => ({ link: 'private' }) }
    : { identity, registry: async () => [], redeemProtectedInvite: async () => ({ profileId: 'same', deviceId: 'same-device' }) } });
  await assert.rejects(prepare({ ownerFile: '/owner.json', guestFile: '/guest.json', serverId }, factory));
  await assert.rejects(main({ phase: 'unknown' }), /unsupported B38 phase/);
});

test('admission warmup repeats only explicit 503 and preserves the exact operation', async () => {
  let calls = 0;
  let waits = 0;
  const intent = { nonce: 'same-intent' };
  const answer = await retryExplicitEnrollmentUnavailable('commit', async () => {
    calls++;
    if (calls < 3) throw new Error('RELAY_UNAVAILABLE');
    return intent;
  }, async ms => { assert.equal(ms, 1000); waits++; }, 4);
  assert.equal(answer, intent);
  assert.equal(calls, 3);
  assert.equal(waits, 2);
  await assert.rejects(retryExplicitEnrollmentUnavailable('prepare', async () => {
    throw new Error('RELAY_ENROLLMENT_DENIED');
  }, async () => { throw new Error('unexpected retry'); }), /after 1 attempt/);
});

test('temporary Relay alias restores the exact Community registry route on success and failure', async () => {
  const original = 'pawtalk://127.0.0.1:11446/' + 'f'.repeat(64);
  const alias = 'https://relay.pawtalk.net:11446';
  let address = original;
  const membership = { async remember(next, expected) {
    assert.equal(expected, address);
    assert.equal(next.config.serverId, serverId);
    address = next.address;
  } };
  const record = { address: original, name: 'Installed Community' };
  assert.equal(await withTemporaryRelayAddress(membership, record, serverId, alias, async () => {
    assert.equal(address, alias);
    return 'enrolled';
  }), 'enrolled');
  assert.equal(address, original);
  await assert.rejects(withTemporaryRelayAddress(membership, record, serverId, alias, async () => {
    assert.equal(address, alias);
    throw new Error('test enrollment failure');
  }), /test enrollment failure/);
  assert.equal(address, original);
});
