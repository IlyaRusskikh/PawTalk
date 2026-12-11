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
  const lock = createPawLockController({
    adapter: { availability: async () => availability,
      async verify(input) { calls++; assert.deepEqual(input, { windowId: scope.window, message: 'Confirm access to Paw' });
        return response instanceof Promise ? response : response; } },
    idleSeconds: () => idle, systemAccess: { status: () => system,
      capture() { const accepted = systemGeneration;
        if (system !== 'available') throw new Error('system closed');
        return () => { if (accepted !== systemGeneration || system !== 'available') throw new Error('system changed'); }; } },
    onRevoke: () => revocations++,
  });
  return { lock, calls: () => calls, revocations: () => revocations,
    focused: () => focused, setFocus: v => { focused = v; }, setSystem: v => { system = v; systemGeneration++; },
    setIdle: v => { idle = v; }, setAvailability: v => { availability = v; }, setResponse: v => { response = v; } };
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

test('late Verified after system restriction or profile switch is discarded', async () => {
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

test('idle timeout revokes grant but Never still honors system lock', async () => {
  const f = fixture();
  f.lock.select({ ...scope, savedSetting: 'on', idleMinutes: 1 });
  assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), 'verified');
  f.setIdle(60);
  assert.equal(f.lock.status().access, false);
  assert.equal(f.revocations() >= 2, true);
  f.lock.select({ ...scope, savedSetting: 'on', idleMinutes: null });
  f.setIdle(100000);
  assert.equal(await f.lock.verify({ ...scope, purpose: 'unlock', focused: f.focused }), 'verified');
  f.setSystem('locked');
  f.lock.onSystemRestriction();
  f.setSystem('available');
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
