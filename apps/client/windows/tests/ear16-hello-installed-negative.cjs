'use strict';

// Unpublished installed QA: exercise the exact installed Hello addon and its
// Main-side window binding without showing a consent prompt.
const { app, BrowserWindow } = require('electron');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createPawLockNativeAdapter } = require('../electron/paw-lock-native-adapter.cjs');

const reportPath = process.env.PAWTALK_EAR16_NEGATIVE_RESULT_PATH;
if (process.platform !== 'win32' || process.env.PAWTALK_INSTALLED_QA_FIXTURE !== '1' ||
    process.env.PAWTALK_EAR16_INSTALLED_NEGATIVE !== '1' ||
    !reportPath || !path.isAbsolute(reportPath)) {
  throw new Error('EAR-16 negative QA requires an installed Windows fixture');
}

async function main() {
  await app.whenReady();
  const native = require(path.join(process.resourcesPath, 'pawtalk_hello.node'));
  const window = new BrowserWindow({ width: 320, height: 200, show: false,
    webPreferences: { sandbox: true, contextIsolation: true, nodeIntegration: false } });
  let nativeVerifyCalls = 0;
  const bridge = createPawLockNativeAdapter({
    native: {
      availability: () => native.availability(),
      verify(handle) { nativeVerifyCalls++; return native.verify(handle); },
    },
    getWindow: () => window,
    windowId: 'ear16-installed-negative',
  });
  const result = { result: 'FAIL', installedQa: true, electron: process.versions.electron,
    availability: null, invalidHandle: null, hiddenWindow: null, destroyedWindow: null,
    nativeVerifyCalls: null };
  try {
    result.availability = await bridge.availability();
    assert.match(result.availability,
      /^(available|unavailable|device-missing|not-configured|policy-denied|busy|error)$/);
    result.invalidHandle = await native.verify(Buffer.alloc(0));
    assert.equal(result.invalidHandle, 'unavailable');
    const request = { windowId: 'ear16-installed-negative', message: 'Confirm access to Paw' };
    result.hiddenWindow = await bridge.verify(request);
    assert.equal(result.hiddenWindow, 'unavailable');
    assert.equal(await bridge.verify({ ...request, extra: 'untrusted' }), 'unavailable');
    assert.equal(await bridge.verify({ ...request, windowId: 'another-window' }), 'unavailable');
    assert.equal(await bridge.verify({ ...request, message: 'Other message' }), 'unavailable');
    window.destroy();
    result.destroyedWindow = await bridge.verify(request);
    assert.equal(result.destroyedWindow, 'unavailable');
    result.nativeVerifyCalls = nativeVerifyCalls;
    assert.equal(nativeVerifyCalls, 0, 'invalid or closed requests must not reach native Hello');
    result.result = 'PASS';
  } catch (error) {
    result.reason = error.message;
    process.exitCode = 1;
  } finally {
    if (!window.isDestroyed()) window.destroy();
    fs.writeFileSync(reportPath, JSON.stringify(result) + '\n', { flag: 'wx', mode: 0o600 });
    app.exit(result.result === 'PASS' ? 0 : 1);
  }
}

main().catch(error => { console.error(error); app.exit(1); });
