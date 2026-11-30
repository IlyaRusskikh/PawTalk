import assert from 'node:assert/strict';
import test from 'node:test';
import nativeCode from '../electron/friends-native-friend-code.cjs';
import relayAdmissions from '../electron/friends-relay-admissions.cjs';
import relayPolicy from '../electron/friends-relay-policy.cjs';

const { changeCurrentFriendsCode } = nativeCode;
const { FriendsRelayAdmissions } = relayAdmissions;
const id = char => char.repeat(64);
const profileId = id('a');
const deviceId = id('b');
const route = Object.freeze({ origin: 'https://relay.pawtalk.net', relayId: id('c'),
  generationId: id('d'), tlsFingerprint: id('e') });
const codeId = id('f');
const unavailable = { status: 'unavailable', codeId };

async function fixture(t) {
  let now = 100_000;
  const state = new Map();
  const storage = { transaction: work => work({
    getState(_namespace, key) { return state.get(key) ? Buffer.from(state.get(key)) : null; },
    putState(_namespace, key, data) { state.set(key, Buffer.from(data)); },
  }) };
  const clock = () => now;
  const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
  const result = { origin: route.origin, relayId: route.relayId, generationId: route.generationId,
    fingerprint: route.tlsFingerprint, grantId: id('1'), profileId, deviceId, expiresAtMs: now + 1000 };
  const requireCurrent = () => true;
  assert.equal((await admissions.save({ result, expectedRevision: 0, requireCurrent })).status, 'saved');
  const identity = { get: async () => ({ profileId, profileKey: 'fixture-root' }) };
  const devices = { get: async () => ({ profileId, deviceId, deviceKey: 'fixture-device' }) };
  const readStoredProof = t.mock.fn(async () => ({ fixture: true }));
  const readCurrentDevice = t.mock.fn(async () => null);
  const openTLS = t.mock.fn(async () => { assert.fail('invalid local authority must not dial Relay'); });
  const input = { identity, devices, admissions, rosters: { readStoredProof, readCurrentDevice }, profileId,
    route, codeId, operation: 'issue', clock, requireCurrent, openTLS };
  return { input, readStoredProof, openTLS, result, setTime(value) { now = value; },
    setDenied: denied => relayPolicy.changeFriendsRelayDenylist({ storage, profileId, relayId: route.relayId, denied, requireCurrent }) };
}

test('code issue and revoke require a current saved admission for the exact route', async t => {
  const f = await fixture(t);
  for (const route of [
    { ...f.input.route, origin: 'https://different.pawtalk.net' },
    { ...f.input.route, generationId: id('2') },
    { ...f.input.route, tlsFingerprint: id('2') },
  ]) {
    assert.deepEqual(await changeCurrentFriendsCode({ ...f.input, route }), unavailable);
  }
  assert.equal((await f.input.admissions.retire({ result: f.result, expectedRevision: 1,
    requireCurrent: f.input.requireCurrent })).status, 'retired');
  assert.deepEqual(await changeCurrentFriendsCode({ ...f.input, operation: 'revoke' }), unavailable);
  assert.equal(f.readStoredProof.mock.callCount(), 0);
  assert.equal(f.openTLS.mock.callCount(), 0);
});

test('an expired grant, stale roster, or regressing clock cannot open the mailbox', async t => {
  const f = await fixture(t);
  assert.deepEqual(await changeCurrentFriendsCode(f.input), unavailable);
  assert.equal(f.readStoredProof.mock.callCount(), 1);
  assert.deepEqual(await changeCurrentFriendsCode({ ...f.input, identity: { async get() {
    f.setTime(99_999);
    return f.input.identity.get();
  } } }), unavailable);
  f.setTime(f.result.expiresAtMs);
  assert.deepEqual(await changeCurrentFriendsCode(f.input), unavailable);
  assert.equal(f.readStoredProof.mock.callCount(), 1);
  f.setTime(100_000);
  assert.deepEqual(await changeCurrentFriendsCode({ ...f.input, rosters: {
    ...f.input.rosters,
    async readCurrentDevice() {
      f.setTime(100_001);
      return { deviceKey: 'fixture-device', rosterHead: id('2'), expiresAtMs: 100_001 };
    },
  } }), unavailable);
  assert.equal(f.openTLS.mock.callCount(), 0);
});

test('blocking a Relay cancels Friends code work that is waiting for its roster', async t => {
  const f = await fixture(t);
  const rosterRead = Promise.withResolvers();
  const resume = Promise.withResolvers();
  const issue = changeCurrentFriendsCode({ ...f.input, rosters: {
    ...f.input.rosters,
    async readCurrentDevice() {
      rosterRead.resolve();
      await resume.promise;
      return { deviceKey: 'fixture-device', rosterHead: id('2'), expiresAtMs: 100_999 };
    },
  } });
  await rosterRead.promise;
  try { assert.equal(await f.setDenied(true), 'updated'); }
  finally { resume.resolve(); }
  assert.deepEqual(await issue, unavailable);
  assert.equal(f.openTLS.mock.callCount(), 0);
});
