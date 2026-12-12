'use strict';

// Qualifies the checked-in Friends DPAPI target built with Electron headers on
// an official Windows MSVC/WinSDK runner. This does not enable it in the app.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const path = require('node:path');

const root = path.resolve(__dirname, '../../../..');
const addonPath = path.join(root, 'apps/client/windows/native/friends-protection/build/Release/pawtalk_friends_dpapi.node');

function verify() {
  assert.equal(process.platform, 'win32');
  assert.equal(process.arch, 'x64');
  assert.equal(process.versions.electron, require(path.join(root, 'package.json')).devDependencies.electron);
  const native = require(addonPath);
  const scope = randomBytes(32);
  const otherScope = randomBytes(32);
  const secret = randomBytes(256);
  const sealed = native.protect(secret, scope);
  assert.ok(Buffer.isBuffer(sealed) && sealed.length > secret.length);
  assert.deepEqual(native.unprotect(sealed, scope), secret);
  assert.throws(() => native.unprotect(sealed, otherScope));
  assert.throws(() => native.protect(secret, Buffer.alloc(31)), { code: 'FRIENDS_DPAPI_INPUT' });
  assert.throws(() => native.unprotect(Buffer.alloc(0), scope), { code: 'FRIENDS_DPAPI_INPUT' });
  const damaged = Buffer.from(sealed);
  damaged[Math.floor(damaged.length / 2)] ^= 1;
  assert.throws(() => native.unprotect(damaged, scope));
  secret.fill(0);
  console.log('PASS official MSVC Friends DPAPI in Electron: roundtrip, purpose isolation, invalid input, tamper');
}

if (process.versions.electron) {
  const { app } = require('electron');
  app.disableHardwareAcceleration();
  app.commandLine.appendSwitch('disable-background-networking');
  app.whenReady().then(() => {
    // Let Electron finish the ready tick and close its native services through
    // the normal quit path. Immediate app.exit() coincided with intermittent
    // Windows 2022 shutdown crashes after the PASS marker.
    try { verify(); setTimeout(() => app.quit(), 100); }
    catch (error) { console.error(error); app.exit(1); }
  }).catch(error => { console.error(error); app.exit(1); });
} else {
  assert.equal(process.platform, 'win32');
  const electron = require('electron');
  const childEnv = { ...process.env };
  delete childEnv.ELECTRON_RUN_AS_NODE;
  for (let attempt = 1; attempt <= 3; attempt++) {
    const result = spawnSync(electron, [__filename], {
      cwd: root,
      encoding: 'utf8',
      timeout: 30000,
      env: childEnv,
      windowsHide: true,
    });
    if (result.stdout) process.stdout.write(result.stdout);
    if (result.stderr) process.stderr.write(result.stderr);
    if (result.error) throw result.error;
    assert.equal(result.status, 0, `Electron DPAPI smoke attempt ${attempt} exited ${result.status}`);
    assert.match(result.stdout, /PASS official MSVC Friends DPAPI in Electron/);
  }
}
