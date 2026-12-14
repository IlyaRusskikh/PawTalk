import assert from 'node:assert/strict';
import { spawn, spawnSync, execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { extractFile, listPackage } from '@electron/asar';
import { requireInstalledMainForeground } from './friends-stock-main-foreground.mjs';

// Opt-in native QA for two unpublished, source-identified Electron packages.
// This qualifies their exact identity containers, not a released updater.
assert.equal(process.platform, 'win32');
assert.equal(process.arch, 'x64');
const root = path.resolve(import.meta.dirname, '../../../..');
const transition = '74193e15';
const manifests = process.argv.slice(2);
assert.equal(manifests.length, 2, 'Pass the legacy and direct-DPAPI QA manifests');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const digestFile = file => new Promise((resolve, reject) => {
  const hash = createHash('sha256');
  const stream = createReadStream(file);
  stream.on('data', chunk => hash.update(chunk));
  stream.once('error', reject);
  stream.once('end', () => resolve(hash.digest('hex')));
});
const selectedSource = ['apps/client/windows/src', 'apps/client/windows/electron',
  'apps/client/windows/assets', 'apps/client/windows/public', 'apps/client/windows/vite.config.ts',
  'shared', 'vite.config.ts', 'package.json', 'THIRD_PARTY_NOTICES.md', 'licenses',
  'apps/server/internal/access/catalog.json'];
const identitySource = ['main.cjs', 'preload.cjs', 'credentials.cjs', 'friends-identity.cjs',
  'friends-system-access.cjs', 'dm-storage-keys.cjs'];
const exact = [
  {
    direct: false,
    run: 'run-22824ddbd23942ce85e950d76d356a1e',
    sourceHead: '7ec9f1e92e2a1ee5cb7ec049ef5805ba391ad853',
    manifest: '448d1353fc562418538c8611951257b06097a2ca9d8faec10217441d820066f4',
    sourceArchive: '51cbdba7fc96f3b4620e25e350d0b6410aeb69e184f5d31721053746fd698a52',
    builder: '43cfdcd2474fa0e522040be19f7fb6ffb7a69bbe00d7afcb14b75455cfeb6f45',
    asar: '3c7d0a13f8eb372f37248b399d7af244154def60208f0eaae6e33dfc8902c486',
    exe: '770da8e359ce08830e37be88d5b9fc5d333c03678ec11508a78ec9ac59b94308',
    storage: 'f69db5bbc273333eeaeb1be5dc8d25df70d3a8b44ad58d9c51f9beaeb1c74cb6',
  },
  {
    direct: true,
    run: 'run-71b8638d98d846cb84fa86f89ded5864',
    sourceHead: '27e581a7f233b6188cab8e8b057e391b9dd37505',
    manifest: 'd3639a19d0cf14f7ad83a3d031f15167d8d1e4e4bde0f3a779eb3b183dd3f29f',
    sourceArchive: '63128a3c85125aa181cf72b381da740164166b0cc57f781a2736d02f3d373dbb',
    builder: 'b72724b885c4ae0addcf1796af962e5ceb0534c3f866f6eaa048b8df59e776e1',
    asar: 'da4ddc31c8b16e934ebabcc02f531bfb92ec8f41d9a2a1381955e505a017950b',
    exe: '8e4d0fbdfecc0c1e1a1835bcf89d76f689d0eec6f3db93dc120dc79750a8eda7',
    storage: 'f69db5bbc273333eeaeb1be5dc8d25df70d3a8b44ad58d9c51f9beaeb1c74cb6',
    dpapi: '916b9879f09f28d2a2f707c923cdb914cac012562958c937b1b899e8a8ffd532',
  },
];
const ancestor = (earlier, later) => {
  try { execFileSync('git', ['merge-base', '--is-ancestor', earlier, later], { cwd: root }); return true; }
  catch { return false; }
};
async function packageFromManifest(file, expected) {
  const manifest = path.resolve(file);
  const run = path.dirname(manifest);
  assert.equal(path.basename(manifest), 'manifest.json');
  assert.equal(path.basename(run), expected.run);
  assert.equal(await digestFile(manifest), expected.manifest);
  const record = JSON.parse(await readFile(manifest, 'utf8'));
  assert.equal(record.sourceHead, expected.sourceHead);
  assert.equal(record.sourceArchiveSha256, expected.sourceArchive);
  assert.equal(record.appAsarSha256, expected.asar);
  assert.equal(ancestor(record.sourceHead, transition), !expected.direct,
    'Legacy package must precede the direct-DPAPI transition');
  assert.equal(ancestor(transition, record.sourceHead), expected.direct,
    'Direct package must include the approved DPAPI transition');
  assert.equal(record.qaOnly, true);
  assert.equal(record.electronVersion, '45.2.1');
  assert.equal(path.resolve(record.packageDir), path.join(run, 'output', 'win-unpacked'),
    'QA package directory must belong to its exact run');
  assert.equal(await digestFile(path.join(run, 'source.tar')), expected.sourceArchive);
  assert.equal(await digestFile(path.join(run, 'builder.cjs')), expected.builder);
  const regenerated = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-ear14-archive-'));
  try {
    const archive = path.join(regenerated, 'source.tar');
    execFileSync('git', ['archive', '--format=tar', `--output=${archive}`, expected.sourceHead,
      '--', ...selectedSource], { cwd: root, stdio: 'pipe' });
    assert.equal(await digestFile(archive), expected.sourceArchive,
      'Retained QA archive does not match the exact Git revision');
  } finally { await rm(regenerated, { recursive: true, force: true }); }
  const archive = path.join(record.packageDir, 'resources', 'app.asar');
  assert.equal(await digestFile(archive), expected.asar, 'QA ASAR differs from the pinned byte');
  const entries = listPackage(archive);
  for (const name of [...identitySource, ...(expected.direct ? ['friends-protection.cjs'] : [])]) {
    const relative = `apps/client/windows/electron/${name}`;
    const matches = entries.filter(entry =>
      entry.replace(/^[\\/]/, '').replaceAll('\\', '/') === relative);
    assert.equal(matches.length, 1, `Expected one ${relative} in the QA ASAR`);
    const source = execFileSync('git', ['show', `${expected.sourceHead}:${relative}`],
      { cwd: root, maxBuffer: 2 * 1024 * 1024 });
    assert.deepEqual(extractFile(archive, matches[0].replace(/^[\\/]/, '')), source,
      `${relative} differs from the exact source revision`);
  }
  assert.equal(await digestFile(path.join(record.packageDir, 'resources/pawtalk_dm_storage.node')),
    expected.storage);
  if (expected.direct) {
    assert.equal(record.dpapiPrototypeSha256, expected.dpapi);
    assert.equal(await digestFile(path.join(record.packageDir, 'resources/pawtalk_friends_dpapi.node')),
      expected.dpapi, 'QA DPAPI module differs from its pinned byte');
  } else {
    assert.equal(await stat(path.join(record.packageDir, 'resources/pawtalk_friends_dpapi.node')).catch(() => null),
      null, 'Legacy QA package unexpectedly includes direct DPAPI');
  }
  const exe = path.join(record.packageDir, 'PawTalk Current Friends QA.exe');
  assert.ok((await stat(exe)).size > 0);
  assert.equal(await digestFile(exe), expected.exe);
  return { exe, exeSha256: expected.exe, direct: expected.direct,
    sourceHead: expected.sourceHead, asarSha256: expected.asar };
}
const [oldPackage, newPackage] = await Promise.all([
  packageFromManifest(manifests[0], exact[0]), packageFromManifest(manifests[1], exact[1]),
]);
assert.notEqual(oldPackage.sourceHead, newPackage.sourceHead);

function credentialFile(profile) {
  const slot = 'pawtalk:friends:root:v1';
  return path.join(profile, 'credentials', digest(Buffer.from(slot)) + '.secret');
}

async function launch(packageInfo, profile, expression, mainExpression = null) {
  const env = { ...process.env };
  delete env.ELECTRON_RUN_AS_NODE;
  delete env.PAWTALK_DEV_URL;
  const child = spawn(packageInfo.exe, ['--smoke', '--inspect=127.0.0.1:0', '--remote-debugging-address=127.0.0.1',
    '--remote-debugging-port=0', `--user-data-dir=${profile}`], {
    cwd: path.dirname(packageInfo.exe), env, windowsHide: process.env.PAWTALK_EAR14_STORAGE_PROBE !== '1',
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', chunk => { stderr = (stderr + chunk.toString()).slice(-2048); });
  let socket;
  let nextId = 0;
  const pending = new Map();
  const rpc = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++nextId;
    const timer = setTimeout(() => { pending.delete(id); reject(new Error(`${method} timed out`)); }, 20_000);
    pending.set(id, { resolve: value => { clearTimeout(timer); resolve(value); },
      reject: error => { clearTimeout(timer); reject(error); } });
    socket.send(JSON.stringify({ id, method, params }));
  });
  async function evaluate(code) {
    const response = await rpc('Runtime.evaluate', { expression: code, awaitPromise: true, returnByValue: true });
    if (response.exceptionDetails) throw new Error(JSON.stringify(response.exceptionDetails));
    return response.result.value;
  }
  async function evaluateMain(code) {
    const url = stderr.match(/Debugger listening on (ws:\/\/127\.0\.0\.1:\d+\/[a-f0-9-]+)/)?.[1];
    if (!url) throw new Error('QA Main inspector endpoint is unavailable');
    const inspector = new WebSocket(url);
    try {
      await new Promise((resolve, reject) => {
        inspector.addEventListener('open', resolve, { once: true });
        inspector.addEventListener('error', reject, { once: true });
      });
      const response = await new Promise((resolve, reject) => {
        const finish = (error, value) => {
          clearTimeout(timer);
          inspector.removeEventListener('message', onMessage);
          inspector.removeEventListener('close', onClose);
          if (error) reject(error);
          else resolve(value);
        };
        const timer = setTimeout(() => finish(new Error('QA Main evaluation timed out')), 20_000);
        const onClose = () => finish(new Error('QA Main inspector closed before its reply'));
        const onMessage = event => {
          const message = JSON.parse(event.data);
          if (message.id !== 1) return;
          finish(message.error ? new Error(JSON.stringify(message.error)) : null, message.result);
        };
        inspector.addEventListener('message', onMessage);
        inspector.addEventListener('close', onClose, { once: true });
        inspector.send(JSON.stringify({ id: 1, method: 'Runtime.evaluate',
          params: { expression: code, awaitPromise: true, returnByValue: true } }));
      });
      if (response.exceptionDetails) throw new Error(JSON.stringify(response.exceptionDetails));
      return response.result.value;
    } finally { inspector.close(); }
  }
  async function qualifyHistoryIPC() {
    await evaluateMain(`(()=>{const window=process.mainModule.require('electron').BrowserWindow.getAllWindows()[0];
      window.show();window.focus();return true})()`);
    await requireInstalledMainForeground({
      bringToFront: () => rpc('Page.bringToFront'),
      focusDocument: () => evaluate('window.focus()'),
      documentFocused: () => evaluate('document.visibilityState === "visible" && document.hasFocus()'),
      windowActive: () => evaluate('window.desktop.windowActive()'),
      activateWindow() {
        const command = `$shell = New-Object -ComObject WScript.Shell; if (-not $shell.AppActivate(${child.pid})) { exit 1 }`;
        const result = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command],
          { windowsHide: true, encoding: 'utf8', timeout: 10_000 });
        if (result.error) throw result.error;
        assert.equal(result.status, 0, `Could not activate QA Client window: ${result.stderr}`);
      },
    });
    let history;
    for (let attempt = 0; attempt < 50; attempt++) {
      history = await evaluate('window.desktop.initializeFriendsStorage().then(value => value?.status ?? null, error => String(error))');
      if (history !== 'busy') break;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.equal(history, 'initialized', `Packaged Friends history IPC failed: ${history}`);
  }
  async function quitMain() {
    // The old Electron v10 key must reach Chromium Local State before moving
    // the profile to the next package. Only the exact QA Main process receives
    // this local inspector command; no renderer or production IPC is added.
    const url = stderr.match(/Debugger listening on (ws:\/\/127\.0\.0\.1:\d+\/[a-f0-9-]+)/)?.[1];
    if (!url) throw new Error('QA Main inspector endpoint is unavailable');
    const inspector = new WebSocket(url);
    try {
      await new Promise((resolve, reject) => {
        inspector.addEventListener('open', resolve, { once: true });
        inspector.addEventListener('error', reject, { once: true });
      });
      inspector.send(JSON.stringify({ id: 1, method: 'Runtime.evaluate', params: {
        expression: "require('electron').app.exit(0)",
        returnByValue: true,
      } }));
      await new Promise(resolve => setTimeout(resolve, 500));
    } finally { inspector.close(); }
  }
  try {
    let target;
    const deadline = Date.now() + 45_000;
    while (Date.now() < deadline) {
      if (child.exitCode !== null) throw new Error(`QA Client exited ${child.exitCode}: ${stderr}`);
      try {
        const [port] = (await readFile(path.join(profile, 'DevToolsActivePort'), 'utf8')).split(/\r?\n/);
        const response = await fetch(`http://127.0.0.1:${Number(port)}/json/list`,
          { signal: AbortSignal.timeout(1500) });
        target = (await response.json()).find(item => item.type === 'page' && item.url.startsWith('file:'));
        if (target) break;
      } catch { /* Wait for the isolated profile. */ }
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.ok(target, `QA Client window did not load: ${stderr}`);
    socket = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      socket.addEventListener('open', resolve, { once: true });
      socket.addEventListener('error', reject, { once: true });
    });
    socket.addEventListener('message', event => {
      const message = JSON.parse(event.data);
      const request = pending.get(message.id);
      if (!request) return;
      pending.delete(message.id);
      if (message.error) request.reject(new Error(JSON.stringify(message.error)));
      else request.resolve(message.result);
    });
    const readyBy = Date.now() + 30_000;
    while (Date.now() < readyBy) {
      try { if (await evaluate('typeof window.desktop?.createFriendsIdentity === "function"')) break; }
      catch { /* Renderer still loading. */ }
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.equal(await evaluate('typeof window.desktop?.createFriendsIdentity'), 'function');
    const accessBy = Date.now() + 30_000;
    let accessState = 'unknown';
    while (Date.now() < accessBy) {
      accessState = await evaluate('window.desktop.getFriendsSystemAccess().catch(e => String(e))');
      if (accessState === 'available') break;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.equal(accessState, 'available', 'Friends system access remained unavailable');
    const rendered = await evaluate(expression);
    let main = mainExpression === null ? null : await evaluateMain(mainExpression);
    if (process.env.PAWTALK_EAR14_STORAGE_PROBE === '1' && expression === create) {
      assert.match(rendered.profileId, /^[a-f0-9]{64}$/);
      if (packageInfo.direct) await qualifyHistoryIPC();
      main = await evaluateMain(storageProbe(rendered.profileId, packageInfo.direct,
        packageInfo.direct ? 'open' : 'initialize'));
      assert.deepEqual(main, { ok: true }, JSON.stringify(main));
    }
    if (process.env.PAWTALK_EAR14_STORAGE_PROBE === '1' && main?.ok === true &&
        (expression !== create || !packageInfo.direct)) await qualifyHistoryIPC();
    return mainExpression === null ? rendered : { rendered, main };
  } finally {
    socket?.close();
    if (child.exitCode === null && child.signalCode === null) {
      const closed = new Promise(resolve => child.once('exit', resolve));
      let cleanupError;
      try {
        await quitMain();
        if (packageInfo === oldPackage && expression === create) {
          const keyBy = Date.now() + 10_000;
          while (Date.now() < keyBy) {
            if ((await stat(path.join(profile, 'Local State')).catch(() => null))?.size > 0) break;
            await new Promise(resolve => setTimeout(resolve, 100));
          }
          assert.ok((await stat(path.join(profile, 'Local State')).catch(() => null))?.size > 0,
            'Legacy package did not persist its Chromium key state');
        }
      } catch (error) { cleanupError = error; }
      await Promise.race([closed, new Promise(resolve => setTimeout(resolve, 1000))]);
      if (child.exitCode === null) {
        const stopped = spawnSync('taskkill.exe', ['/PID', String(child.pid), '/T', '/F'],
          { windowsHide: true, encoding: 'utf8', timeout: 10_000 });
        if (stopped.error) throw stopped.error;
        await Promise.race([closed, new Promise(resolve => setTimeout(resolve, 5000))]);
        assert.notEqual(child.exitCode, null, `QA process tree remained active: ${stderr}`);
      }
      if (cleanupError) throw cleanupError;
    }
  }
}

const profiles = await Promise.all([
  mkdtemp(path.join(os.tmpdir(), `pawtalk-ear14-upgrade-${randomUUID().slice(0, 8)}-`)),
  mkdtemp(path.join(os.tmpdir(), `pawtalk-ear14-downgrade-${randomUUID().slice(0, 8)}-`)),
]);
const identity = 'window.desktop.getFriendsIdentity().then(v => ({ ok: true, profileId: v?.profileId ?? null }), e => ({ ok: false, code: String(e) }))';
const create = 'window.desktop.createFriendsIdentity().then(v => ({ ok: true, profileId: v?.profileId ?? null }), e => ({ ok: false, code: String(e) }))';
function storageProbe(profileId, direct, operation) {
  assert.match(profileId, /^[a-f0-9]{64}$/);
  assert.ok(['initialize', 'open'].includes(operation));
  return `(async()=>{
    const req=process.mainModule.require.bind(process.mainModule);
    const path=req('node:path');
    const {app,safeStorage}=req('electron');
    const {DMStorageKeyProvider}=req(path.join(app.getAppPath(),'apps/client/windows/electron/dm-storage-keys.cjs'));
    const native=req(path.join(process.resourcesPath,'pawtalk_dm_storage.node'));
    const protection=${direct ? `req(path.join(app.getAppPath(),'apps/client/windows/electron/friends-protection.cjs')).createFriendsProtection({native:req(path.join(process.resourcesPath,'pawtalk_friends_dpapi.node')),legacy:safeStorage,scope:'storage:${profileId}'})` : 'safeStorage'};
    const provider=new DMStorageKeyProvider({root:path.join(app.getPath('userData'),'messenger'),safeStorage:protection,
      newProtection:${direct}});
    let connection;
    try {
      await provider.${operation}(${JSON.stringify(profileId)}, async ({databasePath,key})=>{
        connection=await native.open(databasePath,key,'${operation}');
      });
      return {ok:true};
    } catch(error) {
      return {ok:false,code:error?.code ?? null,message:error?.message ?? null,causeCode:error?.cause?.code ?? null};
    } finally {await connection?.close();}
  })()`;
}
function storageKeyFile(profile, profileId) {
  return path.join(profile, 'messenger', profileId, 'storage.key');
}
try {
  const [legacyProfile, directProfile] = profiles;
  const oldCreated = await launch(oldPackage, legacyProfile, create);
  assert.equal(oldCreated.ok, true, JSON.stringify(oldCreated));
  assert.match(oldCreated.profileId, /^[a-f0-9]{64}$/);
  const legacyBytes = await readFile(credentialFile(legacyProfile));
  assert.equal(legacyBytes.subarray(0, 3).toString('ascii'), 'v10');
  assert.ok((await stat(path.join(legacyProfile, 'Local State'))).size > 0,
    'Legacy profile has no durable Chromium key state');
  const oldStorage = process.env.PAWTALK_EAR14_STORAGE_PROBE === '1'
    ? await readFile(storageKeyFile(legacyProfile, oldCreated.profileId)) : null;
  if (oldStorage) assert.equal(oldStorage.subarray(0, 3).toString('ascii'), 'v10');
  const updatedResult = await launch(newPackage, legacyProfile, identity,
    oldStorage && storageProbe(oldCreated.profileId, true, 'open'));
  const updated = oldStorage ? updatedResult.rendered : updatedResult;
  assert.deepEqual(updated, oldCreated);
  if (oldStorage) {
    assert.deepEqual(updatedResult.main, { ok: true });
    assert.deepEqual(await readFile(storageKeyFile(legacyProfile, oldCreated.profileId)), oldStorage);
  }
  assert.deepEqual(await readFile(credentialFile(legacyProfile)), legacyBytes);
  const rolledBackResult = await launch(oldPackage, legacyProfile, identity,
    oldStorage && storageProbe(oldCreated.profileId, false, 'open'));
  const rolledBack = oldStorage ? rolledBackResult.rendered : rolledBackResult;
  assert.deepEqual(rolledBack, oldCreated);
  if (oldStorage) {
    assert.deepEqual(rolledBackResult.main, { ok: true });
    assert.deepEqual(await readFile(storageKeyFile(legacyProfile, oldCreated.profileId)), oldStorage);
  }
  assert.deepEqual(await readFile(credentialFile(legacyProfile)), legacyBytes);

  const newCreated = await launch(newPackage, directProfile, create);
  assert.equal(newCreated.ok, true, JSON.stringify(newCreated));
  assert.match(newCreated.profileId, /^[a-f0-9]{64}$/);
  const directBytes = await readFile(credentialFile(directProfile));
  assert.equal(directBytes.subarray(0, 21).toString('ascii'), 'PAWTALK-FRIENDS-DPAPI');
  const directStorage = process.env.PAWTALK_EAR14_STORAGE_PROBE === '1'
    ? await readFile(storageKeyFile(directProfile, newCreated.profileId)) : null;
  if (directStorage) assert.equal(directStorage.subarray(0, 21).toString('ascii'), 'PAWTALK-FRIENDS-DPAPI');
  const directDatabase = path.join(directProfile, 'messenger', newCreated.profileId, 'messenger.db');
  const directDatabaseSha256 = directStorage ? await digestFile(directDatabase) : null;
  const downgradedResult = await launch(oldPackage, directProfile, identity,
    directStorage && storageProbe(newCreated.profileId, false, 'open'));
  const downgraded = directStorage ? downgradedResult.rendered : downgradedResult;
  assert.equal(downgraded.ok, false, 'Old safeStorage client unexpectedly read a direct-DPAPI identity');
  assert.match(downgraded.code, /FRIENDS_IDENTITY_UNAVAILABLE/);
  if (directStorage) {
    assert.equal(downgradedResult.main.ok, false, 'Old client unexpectedly read direct-DPAPI storage key');
    assert.ok(['DM_STORAGE_RECOVERY_REQUIRED', 'DM_STORAGE_UNAVAILABLE'].includes(downgradedResult.main.code));
    assert.deepEqual(await readFile(storageKeyFile(directProfile, newCreated.profileId)), directStorage);
    assert.equal(await digestFile(directDatabase), directDatabaseSha256);
  }
  assert.deepEqual(await readFile(credentialFile(directProfile)), directBytes);
  const restoredResult = await launch(newPackage, directProfile, identity,
    directStorage && storageProbe(newCreated.profileId, true, 'open'));
  assert.deepEqual(directStorage ? restoredResult.rendered : restoredResult, newCreated);
  if (directStorage) {
    assert.deepEqual(restoredResult.main, { ok: true });
    assert.deepEqual(await readFile(storageKeyFile(directProfile, newCreated.profileId)), directStorage);
  }
  assert.deepEqual(await readFile(credentialFile(directProfile)), directBytes);

  console.log(JSON.stringify({ result: 'EAR14_QA_UPGRADE_DOWNGRADE_PASS',
    oldSource: oldPackage.sourceHead, newSource: newPackage.sourceHead,
    oldExeSha256: oldPackage.exeSha256, newExeSha256: newPackage.exeSha256,
    oldAsarSha256: oldPackage.asarSha256, newAsarSha256: newPackage.asarSha256,
    legacyRootPreserved: true, directRootPreserved: true, separateProfiles: true,
    productionInstallerQualified: false, storageKeyContainerQualified: Boolean(oldStorage && directStorage),
    storageKeyMainIPCOpenQualified: Boolean(oldStorage && directStorage),
    directStorageFirstCreateIPCQualified: Boolean(directStorage) }));
} finally {
  for (const profile of profiles) {
    assert.equal(path.dirname(profile), os.tmpdir());
    assert.match(path.basename(profile), /^pawtalk-ear14-(?:upgrade|downgrade)-[a-f0-9]{8}-/);
    await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}
