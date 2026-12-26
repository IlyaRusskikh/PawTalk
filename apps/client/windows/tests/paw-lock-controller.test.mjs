import assert from 'node:assert/strict';
import test from 'node:test';
import controller from '../electron/paw-lock-controller.cjs';

const { createPawLockController } = controller;
const profile = 'a'.repeat(64);
const otherProfile = 'b'.repeat(64);
const scope = { profile, window: 'window-1', session: 'session-1' };

function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}

function fixture() {
  let system = 'available';
  let idle = 0;
  let focused = true;
  let availability = 'available';
  let response = 'verified';
  let calls = 0;
  let revocations = 0;
  let systemGeneration = 0;
  let nextTimer = 0;
  const timers = new Map();
  const lock = createPawLockController({
    adapter: { availability: async () => availability,
      async verify(input) { calls++; assert.equal(input.message, 'Confirm access to Paw');
        return response instanceof Promise ? response : response; } },
    idleSeconds: () => idle, systemAccess: { status: () => system,
      capture() { const accepted = systemGeneration;
        if (system !== 'available') throw new Error('system closed');
        return () => { if (accepted !== systemGeneration || system !== 'available') throw new Error('system changed'); }; } },
    onRevoke: () => revocations++,
    setTimer(callback, delay) { assert.equal(delay, 1000); const id = ++nextTimer; timers.set(id, callback); return id; },
    clearTimer(id) { timers.delete(id); },
  });
  return { lock, calls: () => calls, revocations: () => revocations,
    focused: () => focused, setFocus: v => { focused = v; }, setSystem: v => { system = v; systemGeneration++; },
    setIdle: v => { idle = v; }, setAvailability: v => { availability = v; }, setResponse: v => { response = v; },
    timers: () => timers.size,
    tick() { const entries = [...timers.entries()]; timers.clear(); for (const [, callback] of entries) callback(); } };
}

test('unknown saved state closes access; explicit migrated off keeps existing access', () => {
  const f = fixture();
  f.lock.select({ ...scope, savedSetting: undefined });
  assert.equal(f.lock.status().access, false);
  assert.throws(() => f.lock.capture(), /PAW_LOCK_CLOSED/);
  f.lock.select({ ...scope, savedSetting: 'off' });
  assert.equal(f.lock.status().access, true);
  const confirm = f.lock.capture();
  f.lock.select({ ...scope, savedSetting: 'on' });
  assert.throws(confirm, /PAW_LOCK_CLOSED/);
  f.lock.select({ ...scope, savedSetting: 'on', idleMinutes: 'bad' });
  assert.equal(f.lock.status().setting, 'unknown', 'corrupt policy cannot silently become five minutes');
});

test('verified unlock is scoped to profile, window, session and access generation', async () => {
  const f = fixture();
  f.lock.select({ ...scope, savedSetting: 'on' });
  assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), 'verified');
  const confirm = f.lock.capture();
  f.setSystem('locked');
  f.setSystem('available');
  assert.equal(f.lock.status().access, false, 'a missed OS event still revokes the grant');
  assert.throws(confirm, /PAW_LOCK_CLOSED/);
  assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), 'verified');
  const secondConfirm = f.lock.capture();
  f.lock.onSystemRestriction();
  assert.equal(f.lock.status().access, false);
  assert.throws(secondConfirm, /PAW_LOCK_CLOSED/);
  f.lock.select({ ...scope, profile: otherProfile, savedSetting: 'on' });
  assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), 'unavailable');
  assert.equal(f.lock.status().access, false);
  f.lock.select({ ...scope, savedSetting: 'on' });
  assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), 'verified');
  f.lock.onWindowClose();
  assert.equal(f.lock.status().access, false);
});

test('late Verified after system restriction is discarded', async () => {
  const f = fixture();
  f.lock.select({ ...scope, savedSetting: 'on' });
  const pending = deferred();
  f.setResponse(pending.promise);
  const first = f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused });
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), 'unavailable');
  assert.equal(f.calls(), 1);
  f.lock.onSystemRestriction();
  pending.resolve('verified');
  assert.equal(await first, 'stale');
  assert.equal(f.lock.status().access, false);
});

test('revocation cannot start a second native dialog before the first settles', async () => {
  const f = fixture();
  f.lock.select({ ...scope, savedSetting: 'on' });
  const firstResult = deferred();
  f.setResponse(firstResult.promise);
  const first = f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused });
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(f.calls(), 1);
  f.lock.revoke();
  f.setResponse('verified');
  assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), 'unavailable');
  assert.equal(f.calls(), 1, 'revoke does not imply the native dialog is gone');
  firstResult.resolve('verified');
  assert.equal(await first, 'stale');
  assert.equal(f.lock.status().access, false);
  assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), 'verified');
  assert.equal(f.calls(), 2);
});

for (const [label, replacement] of [
  ['profile', { ...scope, profile: otherProfile }],
  ['session', { ...scope, session: 'session-2' }],
  ['window', { ...scope, window: 'window-2' }],
]) {
  test(`late Verified after ${label} replacement is discarded`, async () => {
    const f = fixture();
    f.lock.select({ ...scope, savedSetting: 'on' });
    const oldResult = deferred();
    f.setResponse(oldResult.promise);
    const old = f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused });
    await Promise.resolve();
    await Promise.resolve();
    assert.equal(f.calls(), 1);
    f.lock.select({ ...replacement, savedSetting: 'on' });
    assert.equal(await f.lock.verify({ ...replacement, purpose: 'unlock', focused: f.focused }), 'unavailable');
    oldResult.resolve('verified');
    assert.equal(await old, 'stale');
    assert.equal(f.lock.status().access, false);
    f.setResponse('verified');
    assert.equal(await f.lock.verify({ ...replacement, purpose: 'unlock', focused: f.focused }), 'verified');
    assert.equal(f.lock.status().access, true);
  });
}

test('system access generation rejects a lock and unlock missed by the Paw event hook', async () => {
  const f = fixture();
  f.lock.select({ ...scope, savedSetting: 'on' });
  const pending = deferred();
  f.setResponse(pending.promise);
  const result = f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused });
  await Promise.resolve();
  await Promise.resolve();
  f.setSystem('locked');
  f.setSystem('available');
  pending.resolve('verified');
  assert.equal(await result, 'stale');
  assert.equal(f.lock.status().access, false);
});

test('dialog focus loss waits for return and never grants early', async () => {
  const f = fixture();
  f.lock.select({ ...scope, savedSetting: 'on' });
  const response = deferred();
  const focusReturn = deferred();
  f.setResponse(response.promise);
  const result = f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused,
    waitForFocus: () => focusReturn.promise });
  await Promise.resolve();
  f.setFocus(false);
  response.resolve('verified');
  await Promise.resolve();
  assert.equal(f.lock.status().access, false);
  f.setFocus(true);
  focusReturn.resolve();
  assert.equal(await result, 'verified');
  assert.equal(f.lock.status().access, true);
});

test('Main timer revokes an idle grant without a read; Never still honors system lock', async () => {
  const f = fixture();
  f.lock.select({ ...scope, savedSetting: 'on', idleMinutes: 1 });
  assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), 'verified');
  assert.equal(f.timers(), 1);
  const activeRevocations = f.revocations();
  f.setIdle(30);
  f.tick();
  assert.equal(f.revocations(), activeRevocations);
  assert.equal(f.timers(), 1, 'active session retains one Main-owned timer');
  f.setIdle(60);
  const before = f.revocations();
  f.tick();
  assert.equal(f.revocations(), before + 1, 'timer publishes revocation without status or IPC');
  assert.equal(f.timers(), 0);
  assert.equal(f.lock.status().access, false);
  assert.equal(f.revocations() >= 2, true);
  f.lock.select({ ...scope, savedSetting: 'on', idleMinutes: null });
  f.setIdle(100000);
  assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), 'verified');
  assert.equal(f.timers(), 0, 'Never disables only the idle timer');
  f.setSystem('locked');
  f.lock.onSystemRestriction();
  f.setSystem('available');
  assert.equal(f.lock.status().access, false);
});

test('explicit lock and disposal cancel the idle callback', async () => {
  const f = fixture();
  f.lock.select({ ...scope, savedSetting: 'on', idleMinutes: 5 });
  assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), 'verified');
  assert.equal(f.timers(), 1);
  f.lock.revoke();
  assert.equal(f.timers(), 0);
  assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), 'verified');
  assert.equal(f.timers(), 1);
  f.lock.dispose();
  assert.equal(f.timers(), 0);
  assert.equal(f.lock.status().access, false);
});

test('cancellation and unavailable adapter cannot enable or unlock', async () => {
  const f = fixture();
  f.lock.select({ ...scope, savedSetting: 'off' });
  f.setResponse('cancelled');
  assert.equal(await f.lock.verify({ ...scope, purpose: 'enable', focused: f.focused }), 'cancelled');
  assert.equal(f.lock.status().setting, 'off');
  f.lock.select({ ...scope, savedSetting: 'on' });
  f.setAvailability('unavailable');
  assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), 'unavailable');
  assert.equal(f.lock.status().access, false);
});

test('Windows Hello rejection reasons remain distinct and never grant access', async () => {
  const f = fixture();
  f.lock.select({ ...scope, savedSetting: 'on' });
  for (const reason of ['device-missing', 'not-configured', 'policy-denied', 'busy', 'error']) {
    f.setAvailability(reason);
    assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), reason);
    assert.equal(f.lock.status().access, false);
  }
  f.setAvailability('available');
  for (const reason of ['device-missing', 'not-configured', 'policy-denied', 'busy', 'retries-exhausted']) {
    f.setResponse(reason);
    assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), reason);
    assert.equal(f.lock.status().access, false);
  }
});
