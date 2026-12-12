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
  let saveError = false;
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
    adapter: { availability: async () => 'available', verify: async () => nativeResult },
    idleSeconds: () => 0, systemAccess,
    onRevoke() { access?.revokeTransition(); },
  });
  access = createPawLockAccess({ systemAccess, lock, migration: { resolve: async () => resolution,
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
    } },
    scope: { window: 'bound-window', session: 'bound-session' }, focused: () => true,
    waitForFocus: async () => {}, onBlocked: () => blocked++, publish: state => published.push(state) });
  return { access, published, blocked: () => blocked,
    setResolution: value => { resolution = value; },
    setSystem: value => { system = value; generation++; },
    setNativeResult: value => { nativeResult = value; },
    setSaveError: value => { saveError = value; }, saves: () => saves };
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
