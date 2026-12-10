'use strict';

// Isolated Windows qualification: real Electron safeStorage, the protected
// store adapter, and the pinned native SQLCipher addon. This is not an
// installed-client, power-loss, or production dependency acceptance test.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { randomBytes, randomUUID, createHash } = require('node:crypto');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');

const profileId = 'a'.repeat(64);
const expectedAddonSha = 'f69db5bbc273333eeaeb1be5dc8d25df70d3a8b44ad58d9c51f9beaeb1c74cb6';
const marker = process.env.PAWTALK_PHYSICAL_MARKER;
const root = process.env.PAWTALK_PHYSICAL_ROOT;
const addonPath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
const phase = process.argv[2];

function patterns(value) {
  return [Buffer.from(value, 'utf8'), Buffer.from(value, 'utf16le'),
    createHash('sha256').update('pawtalk-physical-binary-canary\0').update(value).digest()];
}

async function worker() {
  const { app, safeStorage } = require('electron');
  const { DMStorageKeyProvider } = require('../electron/dm-storage-keys.cjs');
  const { openDMTransactionalState } = require('../electron/dm-transactional-state.cjs');
  assert.equal(process.platform, 'win32');
  assert.ok(path.isAbsolute(root) && path.isAbsolute(addonPath) && marker);
  const userData = path.join(root, 'userData');
  fs.mkdirSync(userData, { recursive: true });
  app.setPath('userData', userData);
  await app.whenReady();
  assert.equal(await safeStorage.isAsyncEncryptionAvailable(), true);
  if (phase === 'bootstrap') {
    const sealed = await safeStorage.encryptStringAsync('synthetic bootstrap');
    assert.equal((await safeStorage.decryptStringAsync(sealed)).result, 'synthetic bootstrap');
    process.stdout.write('BOOTSTRAPPED\n');
    app.quit();
    return;
  }
  const native = require(addonPath);
  const keyProvider = new DMStorageKeyProvider({ root: path.join(userData, 'messenger'), safeStorage });
  if (phase === 'missing-key') {
    await assert.rejects(openDMTransactionalState({ keyProvider, native, profileId }),
      error => error?.code === 'DM_STORAGE_RECOVERY_REQUIRED');
    process.stdout.write('MISSING-KEY-DENIED\n');
    app.quit();
    return;
  }
  const storage = await openDMTransactionalState({ keyProvider, native, profileId, initialize: phase === 'write' });
  if (phase === 'write') {
    const body = Buffer.concat(patterns(marker));
    await storage.transaction(async tx => {
      await tx.putState('physical', 'committed', body);
      await tx.putState('physical', 'search-index-fixture', Buffer.from(marker + ' поиск search', 'utf8'));
    });
    body.fill(0);
    // Keep an actual SQLCipher write transaction open while the parent scans
    // the live DB, WAL, SHM, Chromium profile and isolated TEMP directory.
    void storage.transaction(async tx => {
      for (let i = 0; i < 6; i++) {
        const chunk = Buffer.alloc(700_000);
        const bytes = Buffer.concat(patterns(marker));
        for (let offset = 0; offset + bytes.length <= chunk.length; offset += bytes.length) bytes.copy(chunk, offset);
        await tx.putState('physical', 'uncommitted-' + i, chunk);
        chunk.fill(0);
      }
      process.stdout.write('LIVE\n');
      await new Promise(() => {});
    }).catch(error => { process.stderr.write(String(error)); process.exitCode = 1; });
    return;
  }
  if (phase === 'reopen') {
    await storage.transaction(async tx => {
      const saved = await tx.getState('physical', 'committed');
      assert.deepEqual(saved, Buffer.concat(patterns(marker)));
      assert.equal(await tx.getState('physical', 'uncommitted-0'), null);
      assert.equal(await tx.getState('physical', 'uncommitted-5'), null);
    });
    await storage.close();
    assert.throws(() => native.open(path.join(userData, 'messenger', profileId, 'messenger.db'), randomBytes(32), 'open'),
      error => error?.code === 'DM_STORAGE_NATIVE_RECOVERY_REQUIRED');
    process.stdout.write('REOPENED\n');
    app.quit();
    return;
  }
  throw new Error('Unknown physical probe phase');
}

async function filesUnder(directory) {
  const found = [];
  for (const entry of await fsp.readdir(directory, { withFileTypes: true })) {
    const name = path.join(directory, entry.name);
    const observed = await fsp.lstat(name);
    if (entry.isSymbolicLink() || observed.isSymbolicLink()) {
      throw new Error('Physical scan cannot follow a link or reparse entry: ' + name);
    }
    if (entry.isDirectory()) found.push(...await filesUnder(name));
    else if (entry.isFile()) found.push(name);
    else throw new Error('Physical scan cannot inspect an unknown entry: ' + name);
  }
  return found;
}

async function scan(directory, expected, value) {
  const needle = patterns(value);
  const found = needle.map(() => []);
  const files = await filesUnder(directory);
  const inspected = [];
  for (const file of files) {
    let bytes;
    try { bytes = await fsp.readFile(file); }
    catch (error) {
      if (error.code === 'EBUSY' && file.endsWith('messenger.db-shm')) {
        inspected.push({ path: path.relative(directory, file), bytes: fs.statSync(file).size, inspected: false, reason: 'live Windows shared-memory lock' });
        continue;
      }
      throw new Error('Cannot inspect ' + file, { cause: error });
    }
    needle.forEach((pattern, index) => {
      if (bytes.includes(pattern)) found[index].push(path.relative(directory, file));
    });
    inspected.push({ path: path.relative(directory, file), bytes: bytes.length, inspected: true });
  }
  assert.deepEqual(found, expected);
  return inspected;
}

function launch(exe, currentRoot, currentMarker, currentAddon, nextPhase) {
  const env = { ...process.env, PAWTALK_PHYSICAL_ROOT: currentRoot, PAWTALK_PHYSICAL_MARKER: currentMarker,
    PAWTALK_TEST_DM_STORAGE_NATIVE: currentAddon, TEMP: path.join(currentRoot, 'temp'), TMP: path.join(currentRoot, 'temp') };
  delete env.ELECTRON_RUN_AS_NODE;
  const child = spawn(exe, [__filename, nextPhase], { env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '';
  let errors = '';
  child.stdout.on('data', data => { output += data; });
  child.stderr.on('data', data => { errors += data; });
  const ready = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Electron phase timed out: ' + nextPhase + '\n' + output + errors)), 20000);
    child.stdout.on('data', () => {
      if (output.includes(nextPhase === 'write' ? 'LIVE\n' : nextPhase === 'bootstrap' ? 'BOOTSTRAPPED\n' :
        nextPhase === 'missing-key' ? 'MISSING-KEY-DENIED\n' : 'REOPENED\n')) {
        clearTimeout(timer);
        resolve();
      }
    });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('exit', code => {
      if (!output.includes(nextPhase === 'write' ? 'LIVE\n' : nextPhase === 'bootstrap' ? 'BOOTSTRAPPED\n' :
        nextPhase === 'missing-key' ? 'MISSING-KEY-DENIED\n' : 'REOPENED\n')) {
        clearTimeout(timer);
        reject(new Error(`Electron ${nextPhase} exited ${code}: ${output}${errors}`));
      }
    });
  });
  return { child, ready, result: () => ({ output, errors }) };
}

async function exited(child, label) {
  if (child.exitCode === null) {
    await Promise.race([
      new Promise(resolve => child.once('exit', resolve)),
      new Promise((_, reject) => setTimeout(() => reject(new Error(label + ' did not exit')), 5000)),
    ]);
  }
  assert.equal(child.exitCode, 0, label + ' exited cleanly');
}

async function parent() {
  assert.equal(process.platform, 'win32');
  assert.ok(path.isAbsolute(addonPath));
  const exe = path.resolve(__dirname, '../../../../node_modules/electron/dist/electron.exe');
  assert.ok(fs.existsSync(exe), 'Electron 45.2.1 development runtime required');
  const electronVersion = require('../../../../node_modules/electron/package.json').version;
  assert.equal(electronVersion, '45.2.1');
  const addonSha256 = createHash('sha256').update(await fsp.readFile(addonPath)).digest('hex');
  assert.equal(addonSha256, expectedAddonSha, 'exact retained SQLCipher addon required');
  const currentRoot = path.join(__dirname, '../../../..', 'plans/friends-dm/physical-storage-' + randomUUID());
  const currentMarker = 'PawPhysical-' + randomBytes(20).toString('hex');
  await fsp.mkdir(path.join(currentRoot, 'temp'), { recursive: true });
  const positive = path.join(currentRoot, 'positive-control');
  await fsp.mkdir(positive);
  await fsp.writeFile(path.join(positive, 'plaintext.bin'), Buffer.concat(patterns(currentMarker)));
  const positiveBytes = await fsp.readFile(path.join(positive, 'plaintext.bin'));
  assert.ok(patterns(currentMarker).every(needle => positiveBytes.includes(needle)), 'all three marker forms must be detectable');
  const bootstrap = launch(exe, currentRoot, currentMarker, addonPath, 'bootstrap');
  await bootstrap.ready;
  await exited(bootstrap.child, 'Electron safeStorage bootstrap');
  assert.ok(fs.existsSync(path.join(currentRoot, 'userData', 'Local State')), 'Chromium Local State was not persisted');
  const write = launch(exe, currentRoot, currentMarker, addonPath, 'write');
  try {
    await write.ready;
    assert.equal((await scan(positive, [['plaintext.bin'], ['plaintext.bin'], ['plaintext.bin']], currentMarker)).length, 1,
      'positive scan control');
    const liveFiles = await scan(path.join(currentRoot, 'userData'), [[], [], []], currentMarker);
    const tempFiles = await scan(path.join(currentRoot, 'temp'), [[], [], []], currentMarker);
    assert.ok(liveFiles.some(file => file.path.endsWith('messenger.db-wal') && file.inspected), 'live WAL was not inspected');
    assert.equal(write.child.exitCode, null, 'writer must be alive during live scan');
    write.child.kill('SIGKILL');
    if (write.child.exitCode === null) await new Promise(resolve => write.child.once('exit', resolve));
    const afterKill = await scan(path.join(currentRoot, 'userData'), [[], [], []], currentMarker);
    const shm = path.join('messenger', profileId, 'messenger.db-shm');
    for (const locked of liveFiles.filter(file => !file.inspected)) {
      assert.equal(locked.path, shm, 'only the live SQLCipher SHM may be locked');
      assert.ok(afterKill.some(file => file.path === locked.path && file.inspected), 'locked live SHM must be inspected after termination');
    }
    await scan(path.join(currentRoot, 'temp'), [[], [], []], currentMarker);
    const reopen = launch(exe, currentRoot, currentMarker, addonPath, 'reopen');
    await reopen.ready;
    await exited(reopen.child, 'Electron reopen');
    const afterReopen = await scan(path.join(currentRoot, 'userData'), [[], [], []], currentMarker);
    const database = path.join(currentRoot, 'userData', 'messenger', profileId, 'messenger.db');
    const container = path.join(path.dirname(database), 'storage.key');
    const beforeMissing = createHash('sha256').update(await fsp.readFile(database)).digest('hex');
    await fsp.rename(container, container + '.held');
    try {
      const missing = launch(exe, currentRoot, currentMarker, addonPath, 'missing-key');
      await missing.ready;
      await exited(missing.child, 'Electron missing-key check');
      assert.equal(fs.existsSync(container), false, 'missing-key path recreated protected container');
      assert.equal(createHash('sha256').update(await fsp.readFile(database)).digest('hex'), beforeMissing,
        'missing-key path modified encrypted database');
    } finally { await fsp.rename(container + '.held', container); }
    const payload = { status: 'PASS', electron: electronVersion, addonSha256,
      liveFiles, tempFiles, afterKill, afterReopen, missingKeyDenied: true, wrongKeyDenied: true, root: currentRoot };
    await fsp.writeFile(path.join(currentRoot, 'results.json'), JSON.stringify(payload, null, 2));
    process.stdout.write(JSON.stringify({ status: payload.status, root: currentRoot, inspected: liveFiles.length + tempFiles.length }) + '\n');
  } finally {
    if (write.child.exitCode === null) write.child.kill();
  }
}

if (phase === 'bootstrap' || phase === 'write' || phase === 'reopen' || phase === 'missing-key') worker().catch(error => { process.stderr.write(String(error?.stack || error)); process.exitCode = 1; require('electron').app?.quit(); });
else parent().catch(error => { process.stderr.write(String(error?.stack || error)); process.exitCode = 1; });
