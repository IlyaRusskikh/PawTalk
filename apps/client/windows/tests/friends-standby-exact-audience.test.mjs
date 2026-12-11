import assert from 'node:assert/strict';
import test from 'node:test';
import gate from '../electron/friends-standby-exact-audience.cjs';

const id = digit => digit.repeat(64);
const profileId = id('1');
const localDeviceId = id('2');
const peerId = id('3');
const peerDeviceId = id('4');
const primary = { origin: 'https://relay-a.pawtalk.net', relayId: id('5'), generationId: id('6'), tlsFingerprint: id('7') };
const backup = { origin: 'https://relay-b.pawtalk.net', relayId: id('8'), generationId: id('9'), tlsFingerprint: id('a') };
const input = { profileId, peerId, messageId: id('b'), text: 'exact new text', friendSinceMs: 100,
  expectedPairRevision: 3, signal: new AbortController().signal, requireCurrent: () => true };

function fixture({ targets = [peerDeviceId], rosterHead = id('c'), localRosterHead = id('d'),
  primaryValid = true, backupValid = true, onStage } = {}) {
  let gateOpen = false;
  let staged = 0;
  const tx = {};
  const storage = { transaction: async work => work(tx), delivery: () => ({}) };
  const audience = { localDeviceId, rosterHead, localRosterHead, route: primary, selectionRevision: 7,
    friendSinceMs: 100, pairRevision: 3, targets: targets.map(peerDeviceId => ({ peerDeviceId, pin: 'qualified-pin' })),
    requireCurrent: () => gateOpen, verifyTargets: async seen => {
      assert.equal(seen, tx);
      return primaryValid && gateOpen;
    } };
  const lease = { route: backup, expiresAtMs: 1000, requireCurrent: () => true,
    carrier: { context: { localProfileId: profileId, localDeviceId, peerProfileId: peerId, peerDeviceId,
      route: primary, selectionRevision: 7, friendSinceMs: 100, pairRevision: 3 }, localRosterHead: id('d'),
      peerDevice: { deviceId: peerDeviceId, rosterHead: id('c') }, peerDeviceCount: 1 },
    peerDevice: { deviceId: peerDeviceId, rosterHead: id('c') }, pin: 'qualified-pin', routeBinding: { digest: id('e') },
    async verify(seen) { assert.equal(seen, tx); return backupValid && gateOpen; },
    withAuthority() { assert.fail('the B roster gate must not be reentered while A is held'); } };
  const withTextRecipients = async (scope, work) => {
    assert.equal(scope.storage, storage);
    assert.equal(scope.reconcileMissing, false);
    assert.equal(gateOpen, false);
    gateOpen = true;
    try { return await work(audience); } finally { gateOpen = false; }
  };
  const stagePacket = async (_request, scope) => {
    staged++;
    assert.equal(gateOpen, true);
    assert.equal(scope.targets.length, 1);
    assert.equal(scope.targets[0].peerDeviceId, peerDeviceId);
    await onStage?.();
    return await storage.transaction(scope.verifyTargets) ? { status: 'staged' } : { status: 'unavailable' };
  };
  return { storage, audience, lease, withTextRecipients, stagePacket, staged: () => staged };
}

test('exact standby gate stages only the complete one-device audience under A and B checks', async () => {
  const f = fixture();
  assert.deepEqual(await gate.stageExactStandbyAudience({ ...input, storage: f.storage }, f.lease,
    f.withTextRecipients, f.stagePacket), { status: 'staged' });
  assert.equal(f.staged(), 1);
});

test('two-device audience and mismatched signed heads cannot be narrowed to one B pair', async () => {
  for (const options of [{ targets: [peerDeviceId, id('f')] }, { rosterHead: id('f') }, { localRosterHead: id('f') }]) {
    const f = fixture(options);
    assert.deepEqual(await gate.stageExactStandbyAudience({ ...input, storage: f.storage }, f.lease,
      f.withTextRecipients, f.stagePacket), { status: 'unavailable' });
    assert.equal(f.staged(), 0);
  }
  const sameRoute = fixture();
  sameRoute.lease.route = primary;
  assert.deepEqual(await gate.stageExactStandbyAudience({ ...input, storage: sameRoute.storage }, sameRoute.lease,
    sameRoute.withTextRecipients, sameRoute.stagePacket), { status: 'unavailable' });
  assert.equal(sameRoute.staged(), 0);
});

test('revoke or roster fork before writer keeps B unprepared', async () => {
  for (const options of [{ primaryValid: false }, { backupValid: false }]) {
    const f = fixture(options);
    assert.deepEqual(await gate.stageExactStandbyAudience({ ...input, storage: f.storage }, f.lease,
      f.withTextRecipients, f.stagePacket), { status: 'unavailable' });
    assert.equal(f.staged(), 0);
  }
});

test('revocation between preflight and packet writer rejects the commit', async () => {
  let f;
  f = fixture({ onStage: () => { f.lease.requireCurrent = () => false; } });
  assert.deepEqual(await gate.stageExactStandbyAudience({ ...input, storage: f.storage }, f.lease,
    f.withTextRecipients, f.stagePacket), { status: 'unavailable' });
  assert.equal(f.staged(), 1, 'the writer attempted but its second authority check rejected the packet');
});

test('competing prepares are serialized by the existing primary roster gate', async () => {
  const f = fixture();
  const original = f.withTextRecipients;
  let tail = Promise.resolve();
  let open = 0;
  let maximum = 0;
  let committed = false;
  const serialized = (scope, work) => {
    const previous = tail;
    let release;
    tail = new Promise(resolve => { release = resolve; });
    return previous.then(async () => {
      open++;
      maximum = Math.max(maximum, open);
      try { return await original(scope, work); }
      finally { open--; release(); }
    });
  };
  const stage = async (request, scope) => {
    assert.equal(await f.storage.transaction(scope.verifyTargets), true);
    await new Promise(resolve => setTimeout(resolve, 1));
    if (committed) return { status: 'unavailable' };
    committed = true;
    return { status: 'staged' };
  };
  const results = await Promise.all([0, 1].map(() => gate.stageExactStandbyAudience({ ...input, storage: f.storage },
    f.lease, serialized, stage)));
  assert.deepEqual(results.map(result => result.status).sort(), ['staged', 'unavailable']);
  assert.equal(maximum, 1);
});
