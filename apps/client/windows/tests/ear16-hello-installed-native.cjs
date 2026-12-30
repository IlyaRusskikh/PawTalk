'use strict';

// Run only through the unpublished, source-built installed QA dispatcher.
// A person must cancel the first real Windows Hello prompt and approve the second.
const { app, BrowserWindow } = require('electron');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { createPawLockNativeAdapter } = require('../electron/paw-lock-native-adapter.cjs');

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
  await new Promise(resolve => setTimeout(resolve, 500));
}

async function main() {
  await app.whenReady();
  const native = require(path.join(process.resourcesPath, 'pawtalk_hello.node'));
  const window = new BrowserWindow({ width: 540, height: 240, show: false,
    webPreferences: { sandbox: true, contextIsolation: true, nodeIntegration: false } });
  const bridge = createPawLockNativeAdapter({ native, getWindow: () => window, windowId: 'ear16-installed' });
  const result = { result: 'FAIL', installedQa: true, electron: process.versions.electron,
    availability: await bridge.availability(), cancelled: null, verified: null };
  try {
    assert.equal(result.availability, 'available', 'Windows Hello is not configured on this host');
    await showStep(window, 'Cancel the first Windows Hello prompt. Do not enter your PIN.');
    result.cancelled = await bridge.verify({ windowId: 'ear16-installed', message: 'Confirm access to Paw' });
    assert.equal(result.cancelled, 'cancelled', 'The first prompt must be cancelled');
    await showStep(window, 'Approve the second Windows Hello prompt using the configured system method.');
    result.verified = await bridge.verify({ windowId: 'ear16-installed', message: 'Confirm access to Paw' });
    assert.equal(result.verified, 'verified', 'The second prompt must be verified');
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
