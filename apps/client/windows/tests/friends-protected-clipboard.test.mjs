import assert from 'node:assert/strict';
import test from 'node:test';
import module from '../electron/friends-protected-clipboard.cjs';
import accessModule from '../electron/paw-lock-access.cjs';
import controllerModule from '../electron/paw-lock-controller.cjs';

const { createFriendsProtectedClipboard } = module;
const { createPawLockAccess } = accessModule;
const { createPawLockController } = controllerModule;
const profileId = 'a'.repeat(64);

function clipboardFixture() {
  let text = '';
  let formats = [];
  let cleared = 0;
  let rejectWrite = false;
  const clipboard = {
    async writeText(value) {
      if (rejectWrite) throw new Error('clipboard unavailable');
      text = value;
      formats = ['text/plain'];
    },
    async readText() { return text; },
    async read() { return formats.length ? [{ types: formats.slice() }] : []; },
    async clear() { text = ''; formats = []; cleared++; },
  };
  return { clipboard, get text() { return text; }, get cleared() { return cleared; },
    replace(value, nextFormats = ['text/plain']) { text = value; formats = nextFormats; },
    rejectNextWrite() { rejectWrite = true; },
  };
}

test('manual Paw lock clears only the unchanged Friends clipboard, not Community text', async () => {
  const os = clipboardFixture();
  const copied = createFriendsProtectedClipboard(os.clipboard);
  let access;
  let blockedClear;
  const systemAccess = { status: () => 'available', capture: () => () => {}, refresh() {},
    invalidate() {}, dispose() {} };
  const lock = createPawLockController({ adapter: { availability: async () => 'available',
    verify: async () => 'verified' }, idleSeconds: () => 0, systemAccess,
  onRevoke() { access?.revokeTransition(); } });
  access = createPawLockAccess({ systemAccess, lock,
    migration: { resolve: async () => ({ state: 'on', profileId, idleMinutes: 5 }), repair: async () => {} },
    settings: { save: async () => {} }, scope: { window: 'window', session: 'session' },
    focused: () => true, waitForFocus: async () => {},
    onBlocked() { blockedClear = copied.clearIfUnchanged(); } });
  assert.equal(await access.reload(), 'paw-locked');
  assert.equal(await access.unlock(), 'verified');
  await copied.writeText('private Paw message');
  assert.equal(access.manualLock(), true);
  assert.equal(await blockedClear, true);
  assert.equal(os.text, '');
  assert.equal(os.cleared, 1);

  assert.equal(await access.unlock(), 'verified');
  await copied.writeText('another Paw message');
  os.replace('Community text');
  assert.equal(access.manualLock(), true);
  assert.equal(await blockedClear, false);
  assert.equal(os.text, 'Community text');
  assert.equal(os.cleared, 1);
});

test('system restriction clears an unchanged Friends copy', async () => {
  const os = clipboardFixture();
  const copied = createFriendsProtectedClipboard(os.clipboard);
  let restrictedClear;
  const lock = createPawLockController({ adapter: { availability: async () => 'available',
    verify: async () => 'verified' }, idleSeconds: () => 0,
  systemAccess: { status: () => 'available', capture: () => () => {} },
  onRevoke() { restrictedClear = copied.clearIfUnchanged(); } });
  lock.select({ profile: profileId, window: 'window', session: 'session', savedSetting: 'on' });
  assert.equal(await lock.verify({ profile: profileId, window: 'window', session: 'session',
    purpose: 'unlock', focused: () => true }), 'verified');
  await copied.writeText('private Paw card');
  lock.onSystemRestriction();
  assert.equal(await restrictedClear, true);
  assert.equal(os.text, '');
  assert.equal(os.cleared, 1);
  assert.equal(lock.status().access, false);
});

test('failed writes and changed formats do not erase other clipboard data', async () => {
  const os = clipboardFixture();
  const copied = createFriendsProtectedClipboard(os.clipboard);
  await copied.writeText('private Paw card');
  assert.equal(await copied.clearIfUnchanged(), true);
  assert.equal(os.cleared, 1);
  await copied.writeText('private Paw card');
  os.replace('private Paw card', ['image/png', 'text/plain']);
  assert.equal(await copied.clearIfUnchanged(), false);
  assert.equal(os.cleared, 1);
  os.rejectNextWrite();
  await assert.rejects(copied.writeText('failed copy'), /clipboard unavailable/);
  assert.equal(await copied.clearIfUnchanged(), false);
  assert.equal(os.text, 'private Paw card');
});

test('failed Friends copy immediately forgets the previous successful copy', async () => {
  const os = clipboardFixture();
  const copied = createFriendsProtectedClipboard(os.clipboard);
  await copied.writeText('first private Paw card');
  os.rejectNextWrite();
  await assert.rejects(copied.writeText('second private Paw card'), /clipboard unavailable/);
  assert.equal(await copied.clearIfUnchanged(), false);
  assert.equal(os.text, 'first private Paw card');
  assert.equal(os.cleared, 0);
});

test('a pending Friends write is cleared after lock, while an intervening foreign copy is preserved', async () => {
  const os = clipboardFixture();
  const originalWrite = os.clipboard.writeText;
  const gate = Promise.withResolvers();
  os.clipboard.writeText = async value => { await gate.promise; return originalWrite(value); };
  const copied = createFriendsProtectedClipboard(os.clipboard);
  const writing = copied.writeText('private Paw card');
  const locking = copied.clearIfUnchanged();
  gate.resolve();
  await writing;
  assert.equal(await locking, true);
  assert.equal(os.text, '');

  await copied.writeText('another private Paw card');
  const originalRead = os.clipboard.read;
  os.clipboard.read = async () => {
    os.replace('foreign clipboard text');
    return originalRead();
  };
  assert.equal(await copied.clearIfUnchanged(), false);
  assert.equal(os.text, 'foreign clipboard text');
});
