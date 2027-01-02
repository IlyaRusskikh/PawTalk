'use strict';

// Run only through the unpublished, source-built installed QA dispatcher.
// A person must cancel the first real Windows Hello prompt and approve the second.
const { app, BrowserWindow } = require('electron');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { createPawLockNativeAdapter } = require('../electron/paw-lock-native-adapter.cjs');
const { createPawLockController } = require('../electron/paw-lock-controller.cjs');
const { createPawLockAccess } = require('../electron/paw-lock-access.cjs');

const reportPath = process.env.PAWTALK_EAR16_RESULT_PATH;
if (process.env.PAWTALK_INSTALLED_QA_FIXTURE !== '1' ||
    process.env.PAWTALK_EAR16_INTERACTIVE !== '1' ||
    !reportPath || !path.isAbsolute(reportPath) || process.platform !== 'win32') {
  throw new Error('EAR-16 interactive QA requires an installed Windows fixture');
}

async function showStep(window, message) {
  await window.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(
    `<html><body style="font:20px sans-serif;padding:32px"><h1>Paw Lock QA</h1><p>${message}</p></body></html>`)}`);
  window.show();
  window.focus();
  await waitForFocus(window);
  await new Promise(resolve => setTimeout(resolve, 500));
}

async function waitForFocus(window) {
  if (window.isFocused()) return;
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => { window.removeListener('focus', focused); reject(new Error('Paw window did not regain focus')); }, 15_000);
    function focused() { clearTimeout(timer); resolve(); }
    window.once('focus', focused);
  });
}

async function verifyLifecycle(window, bridge) {
  const profile = 'a'.repeat(64);
  const scope = { profile, window: 'ear16-installed', session: 'ear16-qa-session' };
  let revokeOnNextNativeResult = false;
  let controller;
  let access;
  const adapter = {
    availability: () => bridge.availability(),
    verify(input) {
      const pending = bridge.verify(input);
      if (revokeOnNextNativeResult) {
        revokeOnNextNativeResult = false;
        controller.onSystemRestriction();
      }
      return pending;
    },
  };
  const systemAccess = { status: () => 'available', capture: () => () => {}, dispose() {} };
  controller = createPawLockController({ adapter, idleSeconds: () => 0, systemAccess,
    onRevoke() { access?.revokeTransition(); } });
  try {
    access = createPawLockAccess({ systemAccess, lock: controller,
      migration: { resolve: async () => ({ state: 'on', profileId: profile, idleMinutes: 1 }),
        repair: async () => { throw new Error('repair is not part of this fixture'); } },
      settings: { save: async () => { throw new Error('settings are not changed in this fixture'); } },
      scope: { window: scope.window, session: scope.session },
      focused: () => window.isFocused(), waitForFocus: () => waitForFocus(window) });
    assert.equal(await access.reload(), 'paw-locked');
    await showStep(window, 'Approve the third Windows Hello prompt to unlock Paw.');
    const unlock = await access.unlock();
    assert.equal(unlock, 'verified');
    const protectedRead = access.capture();
    protectedRead();
    assert.deepEqual(await access.configuration(),
      { state: 'on', idleMinutes: 1, availability: 'available' });
    const manualLock = access.manualLock();
    assert.equal(manualLock, true);
    assert.equal(access.status(), 'paw-locked');
    assert.throws(protectedRead, /PAW_ACCESS_CLOSED|PAW_LOCK_CLOSED/);
    assert.throws(() => access.capture(), /PAW_ACCESS_CLOSED/);
    await assert.rejects(access.configuration(), /PAW_ACCESS_CLOSED/);
    await showStep(window, 'Approve the fourth Windows Hello prompt. Paw will revoke the pending result before it returns.');
    revokeOnNextNativeResult = true;
    const lateVerified = await access.unlock();
    assert.equal(lateVerified, 'stale');
    assert.equal(access.status(), 'paw-locked');
    return { unlock, manualLock, protectedCaptureRevoked: true, settingsClosedAfterLock: true, lateVerified,
      accessAfterRevoke: access.status() === 'available' };
  } finally { if (access) access.dispose(); else controller.dispose(); }
}

async function main() {
  await app.whenReady();
  const native = require(path.join(process.resourcesPath, 'pawtalk_hello.node'));
  const window = new BrowserWindow({ width: 540, height: 240, show: false,
    webPreferences: { sandbox: true, contextIsolation: true, nodeIntegration: false } });
  const bridge = createPawLockNativeAdapter({ native, getWindow: () => window, windowId: 'ear16-installed' });
  const result = { result: 'FAIL', installedQa: true, electron: process.versions.electron,
    availability: await bridge.availability(), cancelled: null, verified: null, lifecycle: null };
  try {
    assert.equal(result.availability, 'available', 'Windows Hello is not configured on this host');
    await showStep(window, 'Cancel the first Windows Hello prompt. Do not enter your PIN.');
    result.cancelled = await bridge.verify({ windowId: 'ear16-installed', message: 'Confirm access to Paw' });
    assert.equal(result.cancelled, 'cancelled', 'The first prompt must be cancelled');
    await showStep(window, 'Approve the second Windows Hello prompt using the configured system method.');
    result.verified = await bridge.verify({ windowId: 'ear16-installed', message: 'Confirm access to Paw' });
    assert.equal(result.verified, 'verified', 'The second prompt must be verified');
    if (process.env.PAWTALK_EAR16_LIFECYCLE === '1') result.lifecycle = await verifyLifecycle(window, bridge);
    result.result = 'PASS';
  } catch (error) {
    result.reason = error.message;
    process.exitCode = 1;
  } finally {
    fs.writeFileSync(reportPath, JSON.stringify(result) + '\n', { flag: 'wx', mode: 0o600 });
    window.destroy();
    app.exit(result.result === 'PASS' ? 0 : 1);
  }
}

main().catch(error => { console.error(error); app.exit(1); });
