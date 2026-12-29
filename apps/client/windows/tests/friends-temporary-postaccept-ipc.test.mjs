import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';

const require = createRequire(import.meta.url);
const { registerTemporaryPostAcceptIPC } = require('../electron/friends-temporary-postaccept-ipc.cjs');
const id = digit => digit.repeat(64);
const serverId = 'a'.repeat(32);
const peerId = id('b');
const peerDeviceId = id('c');

function harness({ approved = true, selected = null, advancement = ['unavailable', 'waiting'],
  switchProfile = false } = {}) {
  const handlers = new Map();
  const calls = [];
  const signal = new AbortController().signal;
  const scope = { storage: { transaction: async work => work({}) }, profileId: id('d'),
    localDeviceId: id('e'), signal, requireCurrent: () => true };
  const room = { authorityId: id('1'), route: { relayId: id('2'), generationId: id('3') },
    requireCurrent: () => true, release() { calls.push('release-room'); } };
  registerTemporaryPostAcceptIPC({ ipcMain: { handle(name, handler) { handlers.set(name, handler); } },
    authorized() {}, captureDocument: () => () => {}, captureForeground: () => () => {},
    withSelectionAccess: work => work(scope), identity: {}, devices: {}, rosters: {}, membership: {},
    acquireRoom: async () => room, confirmChoice: async () => {
      if (switchProfile) scope.profileId = id('f');
      return approved;
    },
    choice: { readCurrent: async () => selected, async select(input) {
      calls.push('select');
      assert.equal(input.expectedRevision, 0);
      assert.equal(input.expected.authorityId, room.authorityId);
      return { revision: 1 };
    } },
    issuer: { async stage() { calls.push('stage'); return { status: 'queued' }; },
      async submit() { calls.push('submit'); return { status: 'submitted' }; } },
    candidate: { async advance() { calls.push('advance'); return { status: advancement.shift() }; } },
    onChanged() { calls.push('changed'); } });
  const choose = handlers.get('friends-temporary-postaccept-choose');
  return { choose: () => choose({}, serverId, peerId, peerDeviceId), calls };
}

test('explicit temporary B choice stages one exact rendezvous and leaves delivery waiting for the peer', async () => {
  const { choose, calls } = harness();
  assert.deepEqual(await choose(), { status: 'waiting' });
  assert.deepEqual(calls, ['release-room', 'release-room', 'select', 'advance', 'stage', 'submit', 'advance']);
});

test('confirmed peer route reports active only after protected candidate advancement', async () => {
  const { choose, calls } = harness({ selected: { revision: 1 }, advancement: ['active'] });
  assert.deepEqual(await choose(), { status: 'active' });
  assert.deepEqual(calls, ['release-room', 'release-room', 'advance', 'changed']);
});

test('dismissed choice creates no protected selection or network send', async () => {
  const { choose, calls } = harness({ approved: false });
  assert.deepEqual(await choose(), { status: 'cancelled' });
  assert.deepEqual(calls, ['release-room']);
});

test('switching profiles while the confirmation is open cannot select the new profile', async () => {
  const { choose, calls } = harness({ switchProfile: true });
  assert.deepEqual(await choose(), { status: 'unavailable' });
  assert.deepEqual(calls, ['release-room', 'release-room']);
});
