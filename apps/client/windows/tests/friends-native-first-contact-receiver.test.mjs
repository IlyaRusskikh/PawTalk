import assert from 'node:assert/strict';
import test from 'node:test';
import binding from '../electron/dm-signal-binding.cjs';
import admissionsModule from '../electron/friends-relay-admissions.cjs';
import receiverModule from '../electron/friends-native-first-contact-receiver.cjs';

const { provisionDMSignalIdentity } = binding;
const { FriendsRelayAdmissions } = admissionsModule;
const { createNativeFriendsFirstContactReceiver } = receiverModule;
const id = char => char.repeat(64);

test('continued pages from one Relay cannot starve the next admitted route', async () => {
  const profileId = id('a');
  const deviceId = id('b');
  const clock = () => 1_000_000;
  const expiresAtMs = clock() + 1000;
  const requireCurrent = () => true;
  let rows = new Map();
  const storage = { async transaction(work, beforeCommit) {
    const draft = new Map(rows);
    const key = (namespace, name) => namespace + ':' + name;
    const result = await work({
      getState(namespace, name) {
        const value = draft.get(key(namespace, name));
        return value ? Buffer.from(value) : null;
      },
      putState(namespace, name, value) { draft.set(key(namespace, name), Buffer.from(value)); },
      insertState(namespace, name, value) {
        assert(!draft.has(key(namespace, name)));
        this.putState(namespace, name, value);
      },
    });
    beforeCommit?.();
    rows = draft;
    return result;
  } };
  await storage.transaction(tx => provisionDMSignalIdentity(tx, { profileId, deviceId, registrationId: 42 },
    { serialize: () => Buffer.of(1) }));
  const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
  for (const relayId of [id('1'), id('2')]) {
    const result = { origin: 'https://relay.pawtalk.net', relayId, generationId: id('3'), fingerprint: id('4'),
      grantId: id('5'), profileId, deviceId, expiresAtMs };
    assert.equal((await admissions.save({ result, expectedRevision: 0, requireCurrent })).status, 'saved');
  }
  const roster = { rosterHead: id('e'), deviceKey: 'fixture-device-key', expiresAtMs };
  const opened = [];
  const closed = [];
  const calls = [];
  const receiver = await createNativeFriendsFirstContactReceiver({ storage, profileId, clock, requireCurrent,
    identity: { get: async () => ({ profileId, profileKey: 'fixture-root' }) },
    devices: { get: async () => ({ profileId, deviceId, deviceKey: roster.deviceKey }) },
    rosters: { readStoredProof: async () => ({}), readCurrentDevice: async () => roster },
    async openMailbox({ expected }) {
      opened.push(expected.relayId);
      assert.equal(expected.scopes, 2);
      return { relayId: expected.relayId, close() { closed.push(expected.relayId); } };
    },
    async processPage({ mailbox, cursor, onCommitted }) {
      calls.push({ relay: mailbox.relayId, cursor });
      if (mailbox.relayId === id('1')) return { nextCursor: id('6'), ackDeferred: 0 };
      onCommitted();
      return { nextCursor: null, ackDeferred: 0 };
    },
  });
  try {
    for (let page = 0; page < 4; page++) assert.deepEqual(await receiver.poll(), { committed: 0, more: true });
    assert.deepEqual(await receiver.poll(), { committed: 1, more: false });
    assert.deepEqual(opened, [id('1'), id('2')]);
    assert.deepEqual(closed, opened);
    assert.deepEqual(calls.map(call => call.cursor), [null, id('6'), id('6'), id('6'), null]);
  } finally {
    receiver.close();
  }
});
