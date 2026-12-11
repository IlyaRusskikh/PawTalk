'use strict';

// Isolated official MSVC/Electron qualification; does not activate Friends.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { randomBytes, randomUUID } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const root = path.resolve(__dirname, '../../../..');
const addonPath = path.join(root, 'apps/client/windows/native/dm-storage/build/Release/pawtalk_dm_storage.node');

function verify() {
  assert.equal(process.platform, 'win32');
  assert.equal(process.arch, 'x64');
  assert.equal(process.versions.electron, require(path.join(root, 'package.json')).devDependencies.electron);
  const native = require(addonPath);
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'pawtalk-msvc-storage-'));
  const key = randomBytes(32);
  const wrongKey = randomBytes(32);
  const marker = Buffer.from(`PAWTALK-MSVC-STORAGE-${randomUUID()}-ЖИВОЙ`, 'utf8');
  const database = path.join(scratch, `${randomUUID()}.db`);
  try {
    const handle = native.open(database, key, 'initialize');
    handle.begin();
    handle.put('probe', marker, true);
    handle.commit();
    handle.close();
    native.open(database, key, 'verify');
    assert.throws(() => native.open(database, wrongKey, 'verify'));
    const reopened = native.open(database, key, 'open');
    reopened.begin();
    assert.deepEqual(reopened.get('probe'), marker);
    reopened.put('rolled-back', marker, true);
    reopened.rollback();
    reopened.begin();
    assert.equal(reopened.get('rolled-back'), null);
    reopened.commit();
    reopened.close();
    for (const name of fs.readdirSync(scratch)) {
      assert.equal(fs.readFileSync(path.join(scratch, name)).includes(marker), false, `${name} contains plaintext`);
    }
    console.log('PASS official MSVC SQLCipher/OpenSSL in Electron: keyed reopen, wrong key, rollback, physical scan');
  } finally {
    key.fill(0);
    wrongKey.fill(0);
    marker.fill(0);
    assert.equal(path.dirname(fs.realpathSync(scratch)).toLowerCase(), fs.realpathSync(os.tmpdir()).toLowerCase());
    fs.rmSync(scratch, { recursive: true });
  }
}

if (process.versions.electron) {
  const { app } = require('electron');
  app.disableHardwareAcceleration();
  app.commandLine.appendSwitch('disable-background-networking');
  app.whenReady().then(() => {
    try { verify(); app.exit(0); }
    catch (error) { console.error(error); app.exit(1); }
  }).catch(error => { console.error(error); app.exit(1); });
} else {
  assert.equal(process.platform, 'win32');
  const childEnv = { ...process.env };
  delete childEnv.ELECTRON_RUN_AS_NODE;
  const result = spawnSync(require('electron'), [__filename], {
    cwd: root, encoding: 'utf8', timeout: 60000, env: childEnv, windowsHide: true,
  });
  if (result.stdout) process.stdout.write(result.stdout);
  if (result.stderr) process.stderr.write(result.stderr);
  if (result.error) throw result.error;
  assert.equal(result.status, 0, `Electron storage smoke exited ${result.status}`);
  assert.match(result.stdout, /PASS official MSVC SQLCipher\/OpenSSL in Electron/);
}
