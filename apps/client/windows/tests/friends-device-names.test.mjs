import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { CredentialStore } from '../electron/credentials.cjs';
import { FriendsIdentity } from '../electron/friends-identity.cjs';
import { FriendsDeviceIdentity } from '../electron/friends-device-identity.cjs';
import { DMRosterCheckpointStore } from '../electron/dm-roster-checkpoint-store.cjs';
import { DMRosterReader } from '../electron/dm-roster-reader.cjs';
import { registerFriendsDeviceRosterIPC } from '../electron/friends-device-roster-ipc.cjs';
import { loadFriendsDeviceName, readFriendsDeviceName, saveFriendsDeviceName } from '../electron/friends-device-names.cjs';
import { fixtureProtector } from './dm-relay-roster-publication-client.cjs';

const at = 1_800_000_000_000;
const clock = () => at;
const active = () => true;
const id = digit => digit.repeat(64);
const slot = (profileId, deviceId) => `pawtalk:friends:device-name:v1:${profileId}:${deviceId}`;

function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-device-names-'));
  const key = randomBytes(32);
  t.after(() => {
    key.fill(0);
    rmSync(directory, { recursive: true, force: true });
  });
  function open(label) {
    const credentials = new CredentialStore(join(directory, label), fixtureProtector(key));
    const identity = new FriendsIdentity(credentials);
    return { credentials, identity, devices: new FriendsDeviceIdentity({ credentials, friendsIdentity: identity }),
      rosters: new DMRosterReader(new DMRosterCheckpointStore(credentials)) };
  }
  return open;
}

test('protected device names are bounded and strictly scoped across reopen and corrupt records', async t => {
  const open = fixture(t);
  const { credentials } = open('names');
  const profile = id('1'), foreign = id('2'), device = id('3'), sibling = id('4');
  assert.equal(readFriendsDeviceName(' Cafe\u0301 '), 'Café');
  assert.equal(readFriendsDeviceName('a'.repeat(65)), null);
  assert.equal(readFriendsDeviceName(' \n Laptop '), null);
  assert.equal(readFriendsDeviceName('Device\u202e'), null);
  assert.equal(await saveFriendsDeviceName(credentials, profile, device, 'Private Paw laptop', active), true);
  assert.equal(await saveFriendsDeviceName(credentials, profile, sibling, 'Workstation', active), true);
  assert.equal(readFileSync(credentials.file(slot(profile, device))).includes(Buffer.from('Private Paw laptop')), false);

  const reopened = open('names').credentials;
  assert.equal(await loadFriendsDeviceName(reopened, profile, device), 'Private Paw laptop');
  assert.equal(await loadFriendsDeviceName(reopened, foreign, device), null);
  assert.equal(await loadFriendsDeviceName(reopened, profile, id('5')), null);
  assert.equal(await saveFriendsDeviceName(reopened, profile, device, 'Not approved', () => false), false);
  const wrong = JSON.stringify({ version: 1, profileId: foreign, deviceId: device, name: 'Private other profile' });
  await reopened.save(slot(profile, device), wrong);
  assert.equal(await loadFriendsDeviceName(reopened, profile, device), null);
  assert.equal(await loadFriendsDeviceName(reopened, profile, sibling), 'Workstation');
  await reopened.save(slot(profile, device), '{ invalid credential }');
  assert.equal(await loadFriendsDeviceName(reopened, profile, device), null);
  assert.equal(await saveFriendsDeviceName(reopened, profile, device, 'Phone', active), true);
  assert.equal(await saveFriendsDeviceName(reopened, profile, device, ' ', active), true);
  assert.equal(await loadFriendsDeviceName(open('names').credentials, profile, device), null);
});

test('roster only names current signed devices and revocation, expiry and foreground loss withhold data', async t => {
  const open = fixture(t);
  const writer = open('writer');
  const recipient = open('recipient');
  const { profileId } = await writer.identity.create();
  const first = await writer.identity.initializeLocalRoster({ expectedProfileId: profileId, devices: writer.devices,
    rosters: writer.rosters, expiresAtMs: at + 20_000, writerValidUntilMs: at + 30_000, requireCurrent: active, clock });
  assert.equal(first.status, 'ready');
  const invite = await writer.devices.issueDeviceLinkInvitation({ profileId, rosters: writer.rosters, requireCurrent: active, clock });
  assert.equal((await recipient.identity.prepareDeviceLink({ requireCurrent: active })).status, 'ready');
  const response = await recipient.identity.signDeviceLinkResponse({ invite, requireCurrent: active, clock });
  const confirmedFingerprint = response.pairingFingerprint;
  const result = await writer.devices.confirmDeviceLink({ profileId, invitation: invite, response: response.response,
    confirmedFingerprint, rosters: writer.rosters, requireCurrent: active, clock });
  const remote = await recipient.identity.adoptDeviceLink({ result, confirmedFingerprint, rosters: recipient.rosters,
    requireCurrent: active, clock });
  assert.equal(remote.status, 'linked');

  const event = {};
  let visible = true;
  let now = at;
  function ipc(party, rosters = party.rosters, names = party.credentials, readClock = () => now) {
    const handlers = new Map();
    const captureForeground = () => {
      if (!visible) throw new Error('Locked');
      return () => { if (!visible) throw new Error('Lost foreground'); };
    };
    registerFriendsDeviceRosterIPC({ ipcMain: { handle: (name, handler) => handlers.set(name, handler) },
      authorized: value => assert.equal(value, event), captureDocument: () => active, captureForeground,
      ...party, rosters, deviceNames: names, confirmRevocation: active, clock: readClock });
    return (op, ...args) => handlers.get('friends-device-roster-' + op)(event, profileId, ...args);
  }
  const writerIPC = ipc(writer);
  const readerIPC = ipc(recipient);
  const initial = await writerIPC('list');
  assert.equal(initial.rosterHead, remote.rosterHead);
  assert.deepEqual(initial.devices.find(device => device.current),
    { deviceId: first.deviceId, current: true, name: null, activity: 'foreground-local' });
  assert.deepEqual(initial.devices.find(device => !device.current),
    { deviceId: remote.deviceId, current: false, name: null, activity: 'unknown' });
  assert.deepEqual(await writerIPC('rename', remote.deviceId, id('5'), 'Incorrect head'), { status: 'unavailable' });
  assert.deepEqual(await writerIPC('rename', id('6'), initial.rosterHead, 'Unlisted'), { status: 'unavailable' });
  assert.deepEqual(await writerIPC('rename', remote.deviceId, initial.rosterHead, 'Bad\u202e'), { status: 'invalid' });
  assert.deepEqual(await writerIPC('rename', remote.deviceId, initial.rosterHead, 'Travel laptop'), { status: 'saved' });
  assert.deepEqual(await writerIPC('rename', first.deviceId, initial.rosterHead, 'Main'), { status: 'saved' });
  assert.equal((await ipc(open('writer'))('list')).devices.find(device => !device.current).name, 'Travel laptop');
  assert.equal((await readerIPC('list')).devices.find(device => device.current).name, null, 'labels never travel to a linked device');

  const slowNames = ipc(writer, writer.rosters, { async load(...args) {
    const raw = await writer.credentials.load(...args);
    now = initial.expiresAtMs;
    return raw;
  } });
  assert.deepEqual(await slowNames('list'), { status: 'roster-expired' });
  now = at;
  const readings = [at, at + 100, at + 50];
  const rolledClock = ipc(writer, writer.rosters, writer.credentials, () => readings.shift());
  assert.deepEqual(await rolledClock('list'), { status: 'unavailable' });

  const closing = ipc(writer, writer.rosters, { load: writer.credentials.load.bind(writer.credentials),
    save(key, value, options) {
      visible = false;
      return writer.credentials.save(key, value, options);
    } });
  assert.deepEqual(await closing('rename', remote.deviceId, initial.rosterHead, 'Late name'), { status: 'locked' });
  assert.deepEqual(await writerIPC('list'), { status: 'locked' });
  visible = true;
  assert.equal((await writerIPC('list')).devices.find(device => !device.current).name, 'Travel laptop');

  let captured;
  let unblock;
  const staleProof = new Promise(resolve => { unblock = resolve; });
  const waiting = new Promise(resolve => { captured = resolve; });
  const racing = ipc(writer, { useCurrentDevice: writer.rosters.useCurrentDevice.bind(writer.rosters), async readStoredProof(input) {
    const proof = await writer.rosters.readStoredProof(input);
    captured();
    await staleProof;
    return proof;
  } });
  const late = racing('rename', remote.deviceId, initial.rosterHead, 'Renamed during revoke');
  await waiting;
  const revoked = await writer.devices.revokeRosterDevice({ profileId, targetDeviceId: remote.deviceId,
    expectedRosterHead: initial.rosterHead, rosters: writer.rosters, requireCurrent: active, clock });
  assert.ok(revoked);
  unblock();
  assert.deepEqual(await late, { status: 'unavailable' });
  assert.deepEqual((await writerIPC('list')).devices,
    [{ current: true, deviceId: first.deviceId, name: 'Main', activity: 'foreground-local' }]);
  assert.deepEqual(await writerIPC('rename', remote.deviceId, revoked.rosterHead, 'Revoked'), { status: 'unavailable' });
  now += 20_000;
  assert.deepEqual(await writerIPC('list'), { status: 'roster-expired' });
  assert.deepEqual(await writerIPC('rename', first.deviceId, revoked.rosterHead, 'Expired'), { status: 'unavailable' });
});
