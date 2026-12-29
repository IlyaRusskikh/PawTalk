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
    writeText(value) {
      if (rejectWrite) throw new Error('clipboard unavailable');
      text = value;
      formats = ['text/plain'];
    },
    readText: () => text,
    availableFormats: () => formats,
    clear() { text = ''; formats = []; cleared++; },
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
  const systemAccess = { status: () => 'available', capture: () => () => {}, refresh() {},
    invalidate() {}, dispose() {} };
  const lock = createPawLockController({ adapter: { availability: async () => 'available',
    verify: async () => 'verified' }, idleSeconds: () => 0, systemAccess,
  onRevoke() { access?.revokeTransition(); } });
  access = createPawLockAccess({ systemAccess, lock,
    migration: { resolve: async () => ({ state: 'on', profileId, idleMinutes: 5 }), repair: async () => {} },
    settings: { save: async () => {} }, scope: { window: 'window', session: 'session' },
    focused: () => true, waitForFocus: async () => {},
    onBlocked() { copied.clearIfUnchanged(); } });
  assert.equal(await access.reload(), 'paw-locked');
  assert.equal(await access.unlock(), 'verified');
  copied.writeText('private Paw message');
  assert.equal(access.manualLock(), true);
  assert.equal(os.text, '');
  assert.equal(os.cleared, 1);

  assert.equal(await access.unlock(), 'verified');
  copied.writeText('another Paw message');
  os.replace('Community text');
  assert.equal(access.manualLock(), true);
  assert.equal(os.text, 'Community text');
  assert.equal(os.cleared, 1);
});

test('system restriction clears an unchanged Friends copy', async () => {
  const os = clipboardFixture();
  const copied = createFriendsProtectedClipboard(os.clipboard);
  const lock = createPawLockController({ adapter: { availability: async () => 'available',
    verify: async () => 'verified' }, idleSeconds: () => 0,
  systemAccess: { status: () => 'available', capture: () => () => {} },
  onRevoke() { copied.clearIfUnchanged(); } });
  lock.select({ profile: profileId, window: 'window', session: 'session', savedSetting: 'on' });
  assert.equal(await lock.verify({ profile: profileId, window: 'window', session: 'session',
    purpose: 'unlock', focused: () => true }), 'verified');
  copied.writeText('private Paw card');
  lock.onSystemRestriction();
  assert.equal(os.text, '');
  assert.equal(os.cleared, 1);
  assert.equal(lock.status().access, false);
});

test('failed writes and changed formats do not erase other clipboard data', () => {
  const os = clipboardFixture();
  const copied = createFriendsProtectedClipboard(os.clipboard);
  copied.writeText('private Paw card');
  assert.equal(copied.clearIfUnchanged(), true);
  assert.equal(os.cleared, 1);
  copied.writeText('private Paw card');
  os.replace('private Paw card', ['image/png', 'text/plain']);
  assert.equal(copied.clearIfUnchanged(), false);
  assert.equal(os.cleared, 1);
  os.rejectNextWrite();
  assert.throws(() => copied.writeText('failed copy'), /clipboard unavailable/);
  assert.equal(copied.clearIfUnchanged(), false);
  assert.equal(os.text, 'private Paw card');
});

test('failed Friends copy immediately forgets the previous successful copy', () => {
  const os = clipboardFixture();
  const copied = createFriendsProtectedClipboard(os.clipboard);
  copied.writeText('first private Paw card');
  os.rejectNextWrite();
  assert.throws(() => copied.writeText('second private Paw card'), /clipboard unavailable/);
  assert.equal(copied.clearIfUnchanged(), false);
  assert.equal(os.text, 'first private Paw card');
  assert.equal(os.cleared, 0);
});
