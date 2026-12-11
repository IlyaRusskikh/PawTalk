import assert from 'node:assert/strict';
import test from 'node:test';
import routeState from '../electron/friends-relay-auto-route-state.cjs';
import returnGate from '../electron/friends-relay-auto-route-return.cjs';

const id = digit => digit.repeat(64);
const profileId = id('1'), peerId = id('2'), localDeviceId = id('3'), peerDeviceId = id('4');
const primary = { relayId: id('5'), generationId: id('6'), origin: 'https://relay-a.pawtalk.net', tlsFingerprint: id('7') };
const standby = { relayId: id('8'), generationId: id('9'), origin: 'https://relay-b.pawtalk.net', tlsFingerprint: id('a') };
const scope = { profileId, peerId, friendSinceMs: 100, pairRevision: 3 };
const audience = { localDeviceId, localRosterHead: id('b'), rosterHead: id('c'),
  selectionRevision: 7, friendSinceMs: 100, pairRevision: 3, route: primary,
  targets: [{ peerDeviceId }] };
const lease = { route: standby };

function fixture() {
  const rows = new Map();
  const key = (namespace, value) => `${namespace}:${value}`;
  rows.set(key('friends-relay-selection', [profileId, localDeviceId, peerId].join('.')),
    Buffer.from(JSON.stringify({ version: 1, localProfileId: profileId, localDeviceId,
      peerProfileId: peerId, revision: 7, route: primary })));
  const tx = {
    async getState(namespace, value) { const result = rows.get(key(namespace, value)); return result ? Buffer.from(result) : null; },
    async putState(namespace, value, bytes) { rows.set(key(namespace, value), Buffer.from(bytes)); },
    async removeState(namespace, value) { rows.delete(key(namespace, value)); },
  };
  return { rows, tx, key };
}

test('effective B route survives a cold read and fails closed on corruption or changed selection', async () => {
  const f = fixture();
  assert.equal(await routeState.markActiveAutoRoute(f.tx, { profileId, peerId, audience, lease }), true);
  const active = await routeState.readActiveAutoRoute(f.tx, scope);
  assert.equal(active.primary.generationId, primary.generationId);
  assert.equal(active.standby.generationId, standby.generationId);
  assert.equal(await routeState.markActiveAutoRoute(f.tx, { profileId, peerId, audience, lease }), false,
    'a second B send cannot overwrite the protected failover interval');
  const stateKey = f.key('friends-relay-auto-route-state', profileId + '.' + peerId);
  f.rows.set(stateKey, Buffer.from('{bad'));
  assert.equal((await routeState.readActiveAutoRoute(f.tx, scope)).invalid, true);
  f.rows.delete(stateKey);
  assert.equal(await routeState.markActiveAutoRoute(f.tx, { profileId, peerId, audience, lease }), true);
  f.rows.set(f.key('friends-relay-selection', [profileId, localDeviceId, peerId].join('.')),
    Buffer.from(JSON.stringify({ version: 1, localProfileId: profileId, localDeviceId,
      peerProfileId: peerId, revision: 8, route: primary })));
  assert.equal((await routeState.readActiveAutoRoute(f.tx, scope)).invalid, true);
});

test('return requires two separate current authenticated A observations at least 30 seconds apart', () => {
  const route = { ...audience, primary, standby, peerDeviceId,
    localRosterHead: audience.localRosterHead, peerRosterHead: audience.rosterHead };
  const proof = { route: primary, localDeviceId, peerDeviceId, binding: id('d'), recordDigest: id('e'),
    authority: { grantId: id('f'), revision: 7, localRosterHead: id('b'), peerRosterHead: id('c') } };
  const step = (previous, changed = {}) => returnGate.advanceAutoRouteReturn(previous,
    { route, proof, primaryVerified: true, existing: 'clear', nowMs: 10, ...changed });
  const first = step(null);
  assert.equal(first.returnPrimary, false);
  assert.equal(step(first.next, { nowMs: 30_009 }).returnPrimary, false);
  assert.equal(step(first.next, { nowMs: 30_010 }).returnPrimary, true);
  assert.equal(step(first.next, { nowMs: 30_010, proof: { ...proof, route: { ...primary, generationId: id('0') } } }).returnPrimary, false);
  assert.equal(step(first.next, { nowMs: 30_010, proof: { ...proof, authority: { grantId: id('0') } } }).returnPrimary, false);
  assert.equal(step(first.next, { nowMs: 30_010, proof: { ...proof, peerDeviceId: id('0') } }).returnPrimary, false);
  assert.equal(step(first.next, { nowMs: 30_010, primaryVerified: false }).next, null,
    'a failed observation breaks the streak');
  assert.equal(step(first.next, { nowMs: 30_010, existing: 'prepared' }).next, null,
    'a prior unacknowledged packet blocks route return and resets the streak');
  assert.equal(step(first.next, { nowMs: 30_010, existing: 'ambiguous' }).returnPrimary, false);
  assert.equal(step(first.next, { nowMs: 10 }).returnPrimary, false, 'a duplicate observation is not independent');
});
