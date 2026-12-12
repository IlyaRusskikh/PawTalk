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
    adapter: { availability: async () => 'available', verify: async () => 'verified' },
    idleSeconds: () => 0, systemAccess,
    onRevoke() { access?.revokeTransition(); },
  });
  access = createPawLockAccess({ systemAccess, lock, migration: { resolve: async () => resolution },
    scope: { window: 'bound-window', session: 'bound-session' }, focused: () => true,
    waitForFocus: async () => {}, onBlocked: () => blocked++, publish: state => published.push(state) });
  return { access, published, blocked: () => blocked,
    setResolution: value => { resolution = value; },
    setSystem: value => { system = value; generation++; } };
}

test('Main composition closes loading and protected states while allowing a genuine first profile', async () => {
  const f = fixture();
  assert.equal(f.access.status(), 'unavailable');
  assert.throws(() => f.access.capture(), /PAW_ACCESS_CLOSED/);
  assert.equal(await f.access.reload(), 'available');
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
  assert.equal(await f.access.reload(), 'unavailable');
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
