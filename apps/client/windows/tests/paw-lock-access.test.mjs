import assert from 'node:assert/strict';
import test from 'node:test';
import accessModule from '../electron/paw-lock-access.cjs';
import controllerModule from '../electron/paw-lock-controller.cjs';

const { createPawLockAccess } = accessModule;
const { createPawLockController } = controllerModule;
const profileId = 'd'.repeat(64);

function fixture() {
  let system = 'available';
  let generation = 0;
  let resolution = { state: 'absent' };
  let access;
  let blocked = 0;
  let nativeResult = 'verified';
  let nativeAvailability = 'available';
  let saveError = false;
  let saveAfterCommitError = false;
  let resolveError = false;
  let saves = 0;
  const published = [];
  const systemAccess = {
    status: () => system,
    capture() {
      if (system !== 'available') throw new Error('system closed');
      const accepted = generation;
      return () => { if (accepted !== generation || system !== 'available') throw new Error('system changed'); };
    },
    refresh() {}, invalidate() { generation++; }, dispose() { generation++; },
  };
  const lock = createPawLockController({
    adapter: { availability: async () => nativeAvailability, verify: async () => nativeResult },
    idleSeconds: () => 0, systemAccess,
    onRevoke() { access?.revokeTransition(); },
  });
  access = createPawLockAccess({ systemAccess, lock, migration: { resolve: async () => {
    if (resolveError) throw new Error('policy read failure');
    return resolution;
  },
    async repair(selected, confirm) {
      assert.equal(selected, profileId);
      confirm();
      if (saveError) throw new Error('disk failure');
      saves++;
      resolution = { state: 'on', profileId: selected, idleMinutes: 5 };
    } },
    settings: { async save(selected, state, idleMinutes, confirm) {
      assert.equal(selected, profileId);
      confirm();
      if (saveError) throw new Error('disk failure');
      saves++;
      resolution = { state, profileId: selected, idleMinutes };
      if (saveAfterCommitError) throw new Error('acknowledgement lost after rename');
    } },
    scope: { window: 'bound-window', session: 'bound-session' }, focused: () => true,
    waitForFocus: async () => {}, onBlocked: () => blocked++, publish: state => published.push(state) });
  return { access, published, blocked: () => blocked,
    setResolution: value => { resolution = value; },
    setSystem: value => { system = value; generation++; },
    setNativeResult: value => { nativeResult = value; },
    setNativeAvailability: value => { nativeAvailability = value; },
    setSaveError: value => { saveError = value; },
    setSaveAfterCommitError: value => { saveAfterCommitError = value; },
    setResolveError: value => { resolveError = value; }, saves: () => saves };
}

test('Main composition closes loading and protected states while allowing a genuine first profile', async () => {
  const f = fixture();
  assert.equal(f.access.status(), 'unavailable');
  assert.throws(() => f.access.capture(), /PAW_ACCESS_CLOSED/);
  assert.equal(await f.access.reload(), 'available');
  await assert.rejects(f.access.configuration(), /PAW_LOCK_PROFILE_UNAVAILABLE/);
  const before = f.access.capture();
  f.setResolution({ state: 'on', profileId, idleMinutes: 5 });
  assert.equal(await f.access.reload(), 'paw-locked');
  assert.throws(before, /PAW_ACCESS_CLOSED/);
  assert.throws(() => f.access.capture(), /PAW_ACCESS_CLOSED/);
  assert.equal(await f.access.unlock(), 'verified');
  const unlocked = f.access.capture();
  assert.equal(f.access.manualLock(), true);
  assert.throws(unlocked, /PAW_ACCESS_CLOSED/);
  assert.equal(f.access.status(), 'paw-locked');
  assert.ok(f.blocked() > 0);
  assert.ok(f.published.includes('paw-locked'));
});

test('system restriction and missing policy cannot revive an old grant', async () => {
  const f = fixture();
  f.setResolution({ state: 'on', profileId, idleMinutes: 5 });
  await f.access.reload();
  assert.equal(await f.access.unlock(), 'verified');
  const current = f.access.capture();
  f.setSystem('locked');
  f.access.onSystemRestriction();
  f.setSystem('available');
  assert.throws(current);
  assert.equal(f.access.status(), 'paw-locked');
  f.setResolution({ state: 'unknown', profileId });
  assert.equal(await f.access.reload(), 'paw-recovery');
  assert.equal(await f.access.unlock(), 'unavailable');
  f.setResolution({ state: 'off', profileId, idleMinutes: 5 });
  assert.equal(await f.access.getStatus(), 'available', 'explicit status retry re-reads transiently unavailable policy');
});

test('manual lock remains available when Hello becomes unavailable', async () => {
  const f = fixture();
  f.setResolution({ state: 'on', profileId, idleMinutes: 5 });
  await f.access.reload();
  await f.access.unlock();
  f.setNativeAvailability('device-missing');
  assert.equal(f.access.manualLock(), true);
  assert.equal(f.access.status(), 'paw-locked');
  assert.equal(await f.access.unlock(), 'device-missing');
  assert.equal(f.access.status(), 'paw-locked');
});

test('a stale asynchronous migration result cannot reopen a newer policy', async () => {
  const f = fixture();
  let finish;
  f.setResolution(new Promise(resolve => { finish = resolve; }));
  const old = f.access.reload();
  await Promise.resolve();
  f.setResolution({ state: 'on', profileId, idleMinutes: 5 });
  assert.equal(await f.access.reload(), 'paw-locked');
  finish({ state: 'absent' });
  assert.equal(await old, 'paw-locked');
  assert.equal(f.access.status(), 'paw-locked');
});

test('identity transition proof belongs to its exact reload and prior OS generation', async () => {
  const f = fixture();
  f.setResolution({ state: 'off', profileId, idleMinutes: 5 });
  assert.equal(await f.access.reload(), 'available');
  const original = f.access.capture();
  const transition = await f.access.reloadForTransition(profileId);
  assert.equal(typeof transition, 'function', 'normal profile reload supplies a success verifier');
  assert.throws(original, /PAW_ACCESS_CLOSED/);
  assert.doesNotThrow(transition);
  await f.access.reload();
  assert.throws(transition, /PAW_ACCESS_CLOSED/, 'a separate reload revokes the success verifier');

  f.setResolution({ state: 'on', profileId, idleMinutes: 5 });
  await f.access.reload();
  assert.equal(await f.access.unlock(), 'verified');
  assert.throws(transition, /PAW_ACCESS_CLOSED/, 'a separate lock and unlock cannot revive the old reply');
  f.setResolution({ state: 'absent' });
  await f.access.reload();

  f.setResolution({ state: 'off', profileId: 'a'.repeat(64), idleMinutes: 5 });
  assert.equal(await f.access.reloadForTransition(profileId), null,
    'a completed reload for another profile cannot authorize the old identity result');
  f.setResolution({ state: 'absent' });
  await f.access.reload();

  let finish;
  f.setResolution(new Promise(resolve => { finish = resolve; }));
  const superseded = f.access.reloadForTransition(profileId);
  await Promise.resolve();
  f.setResolution({ state: 'absent' });
  assert.equal(await f.access.reload(), 'available');
  finish({ state: 'absent' });
  assert.equal(await superseded, null, 'a newer available policy cannot authorize an older completion');

  f.setResolution(new Promise(resolve => { finish = resolve; }));
  const restricted = f.access.reloadForTransition(profileId);
  await Promise.resolve();
  f.setSystem('locked');
  f.access.onSystemRestriction();
  f.setSystem('available');
  finish({ state: 'absent' });
  assert.equal(await restricted, null, 'lock and unlock during the reload cannot mint a new proof');
});

test('Main change closes personal access during Hello, persists only after verification, and requires a new unlock', async () => {
  const f = fixture();
  f.setResolution({ state: 'off', profileId, idleMinutes: 5 });
  await f.access.reload();
  const before = f.access.capture();
  let finish;
  f.setNativeResult(new Promise(resolve => { finish = resolve; }));
  const enabling = f.access.change({ enabled: true, idleMinutes: 5 });
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(f.access.status(), 'unavailable');
  assert.throws(before, /PAW_ACCESS_CLOSED/);
  assert.equal(f.saves(), 0);
  finish('verified');
  assert.equal(await enabling, 'saved');
  assert.equal(f.access.status(), 'paw-locked');
  f.setNativeResult('verified');
  assert.equal(await f.access.unlock(), 'verified');
  assert.equal(await f.access.change({ enabled: false, idleMinutes: 5 }), 'saved');
  assert.equal(f.access.status(), 'available');
  assert.equal(f.saves(), 2);
});

test('cancel, storage failure, and late Verified after OS restriction cannot weaken a saved policy', async () => {
  const f = fixture();
  f.setResolution({ state: 'on', profileId, idleMinutes: 1 });
  await f.access.reload();
  await f.access.unlock();
  f.setNativeResult('cancelled');
  assert.equal(await f.access.change({ enabled: false, idleMinutes: 1 }), 'cancelled');
  assert.equal(f.saves(), 0);
  assert.equal(f.access.status(), 'paw-locked');
  f.setNativeResult('verified');
  await f.access.unlock();
  f.setSaveError(true);
  assert.equal(await f.access.change({ enabled: false, idleMinutes: 1 }), 'unavailable');
  assert.equal(f.saves(), 0);
  assert.equal(f.access.status(), 'paw-locked');
  f.setSaveError(false);
  await f.access.unlock();
  let finish;
  f.setNativeResult(new Promise(resolve => { finish = resolve; }));
  const changing = f.access.change({ enabled: false, idleMinutes: 1 });
  await Promise.resolve();
  await Promise.resolve();
  f.setSystem('locked');
  f.access.onSystemRestriction();
  finish('verified');
  assert.equal(await changing, 'stale');
  assert.equal(f.saves(), 0);
  f.setSystem('available');
  assert.equal(await f.access.reload(), 'paw-locked');
});

test('an uncertain setting write re-reads disk before reopening access', async () => {
  const f = fixture();
  f.setResolution({ state: 'off', profileId, idleMinutes: 5 });
  await f.access.reload();
  f.setSaveAfterCommitError(true);
  assert.equal(await f.access.change({ enabled: true, idleMinutes: 5 }), 'unavailable');
  assert.equal(f.access.status(), 'paw-locked', 'the committed on policy must remain locked');
  assert.throws(() => f.access.capture(), /PAW_ACCESS_CLOSED/);
});

test('an unreadable setting after an uncertain write stays closed', async () => {
  const f = fixture();
  f.setResolution({ state: 'off', profileId, idleMinutes: 5 });
  await f.access.reload();
  f.setSaveAfterCommitError(true);
  f.setResolveError(true);
  assert.equal(await f.access.change({ enabled: true, idleMinutes: 5 }), 'unavailable');
  assert.equal(f.access.status(), 'unavailable');
  assert.throws(() => f.access.capture(), /PAW_ACCESS_CLOSED/);
});

test('damaged policy repairs only after Hello and remains locked until a separate unlock', async () => {
  const f = fixture();
  f.setResolution({ state: 'unknown', profileId });
  assert.equal(await f.access.reload(), 'paw-recovery');
  assert.throws(() => f.access.capture(), /PAW_ACCESS_CLOSED/);
  assert.equal(await f.access.unlock(), 'unavailable');
  f.setNativeResult('cancelled');
  assert.equal(await f.access.repair(), 'cancelled');
  assert.equal(f.saves(), 0);
  assert.equal(f.access.status(), 'paw-recovery');
  f.setNativeResult('verified');
  assert.equal(await f.access.repair(), 'repaired');
  assert.equal(f.access.status(), 'paw-locked');
  assert.equal(f.saves(), 1);
  assert.throws(() => f.access.capture(), /PAW_ACCESS_CLOSED/);
  assert.equal(await f.access.unlock(), 'verified');
  assert.equal(f.access.status(), 'available');
});

test('late Hello result and failed repair cannot publish an unlocked profile', async () => {
  const f = fixture();
  f.setResolution({ state: 'unknown', profileId });
  await f.access.reload();
  f.setSaveError(true);
  assert.equal(await f.access.repair(), 'unavailable');
  assert.equal(f.access.status(), 'paw-recovery');
  assert.equal(f.saves(), 0);
  f.setSaveError(false);
  let finish;
  f.setNativeResult(new Promise(resolve => { finish = resolve; }));
  const pending = f.access.repair();
  await Promise.resolve();
  await Promise.resolve();
  f.setSystem('locked');
  f.access.onSystemRestriction();
  finish('verified');
  assert.equal(await pending, 'stale');
  f.setSystem('available');
  assert.equal(f.access.status(), 'paw-recovery');
  assert.equal(f.saves(), 0);
});
