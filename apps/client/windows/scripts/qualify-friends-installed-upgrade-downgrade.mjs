import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { extractFile, listPackage, statFile, uncache } from '@electron/asar';
import { requireInstalledMainForeground } from './friends-stock-main-foreground.mjs';

// EAR-14 installed NSIS acceptance. Deliberately opt-in: the two fixture
// manifests are pinned by SHA-256 on the command line, not trusted by location.
// JSON schema: {schema:1,direct:boolean,sourceHead:<40 hex>,installer:<absolute>,
// installerSha256:<64 hex>,installedFiles:{"PawTalk.exe":<sha256>,
// "resources/app.asar":<sha256>,"resources/pawtalk.node":<sha256>,
// "resources/pawtalk_dm_storage.node":<sha256>,
// ["resources/pawtalk_friends_dpapi.node":<sha256>]}}.
// Only run this in a fresh, disposable workflow_dispatch Windows job: NSIS also
// writes uninstall/protocol registration outside the disposable install folder.
assert.equal(process.platform, 'win32');
assert.equal(process.arch, 'x64');
assert.equal(process.env.PAWTALK_EAR14_INSTALLED_QA, '1');
assert.equal(process.env.GITHUB_ACTIONS, 'true', 'Run NSIS transitions only on a disposable hosted runner');
assert.equal(process.env.CI, 'true');
assert.equal(process.env.GITHUB_EVENT_NAME, 'workflow_dispatch');
assert.ok(path.isAbsolute(process.env.RUNNER_TEMP ?? ''));
const root = path.resolve(import.meta.dirname, '../../../..');
const [oldManifest, oldDigest, newManifest, newDigest] = process.argv.slice(2);
assert.ok(oldManifest && newManifest && /^[a-f0-9]{64}$/.test(oldDigest ?? '') &&
  /^[a-f0-9]{64}$/.test(newDigest ?? ''),
  'Usage: node qualify-friends-installed-upgrade-downgrade.mjs OLD.json OLD_SHA256 NEW.json NEW_SHA256');

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const shaFile = file => new Promise((resolve, reject) => {
  const hash = createHash('sha256');
  const stream = createReadStream(file);
  stream.on('data', chunk => hash.update(chunk));
  stream.once('error', reject);
  stream.once('end', () => resolve(hash.digest('hex')));
});
const sourceFiles = ['main.cjs', 'preload.cjs', 'credentials.cjs', 'friends-identity.cjs',
  'dm-storage-keys.cjs'];
const transition = '74193e15';
const ancestor = (earlier, later) => {
  try { execFileSync('git', ['merge-base', '--is-ancestor', earlier, later], { cwd: root }); return true; }
  catch { return false; }
};
function safeInstallFile(directory, relative) {
  assert.equal(typeof relative, 'string');
  assert.match(relative, /^(?![./\\])[A-Za-z0-9_. +/@-]+(?:[\\/][A-Za-z0-9_. +@-]+)*$/);
  assert.ok(!relative.split(/[\\/]/).includes('..'));
  const file = path.resolve(directory, relative);
  assert.ok(file.startsWith(path.resolve(directory) + path.sep));
  return file;
}
async function fixture(file, pinnedDigest, direct) {
  assert.ok(path.isAbsolute(file), 'Fixture manifest path must be absolute');
  assert.equal(await shaFile(file), pinnedDigest, 'Fixture manifest changed');
  const value = JSON.parse(await readFile(file, 'utf8'));
  assert.equal(value.schema, 1);
  assert.equal(value.direct, direct);
  assert.match(value.sourceHead, /^[a-f0-9]{40}$/);
  assert.ok(path.isAbsolute(value.installer), 'Installer path must be absolute');
  assert.match(value.installerSha256, /^[a-f0-9]{64}$/);
  assert.equal(await shaFile(value.installer), value.installerSha256, 'Installer bytes changed');
  assert.equal(ancestor(value.sourceHead, transition), !direct,
    'Old fixture must predate direct-DPAPI transition');
  assert.equal(ancestor(transition, value.sourceHead), direct,
    'New fixture must contain direct-DPAPI transition');
  assert.deepEqual(Object.keys(value.installedFiles).sort(),
    ['PawTalk.exe', 'resources/app.asar', 'resources/pawtalk.node', 'resources/pawtalk_dm_storage.node',
      ...(direct ? ['resources/pawtalk_friends_dpapi.node'] : [])].sort(),
    'Fixture must pin all executable and relevant native files');
  for (const digest of Object.values(value.installedFiles)) assert.match(digest, /^[a-f0-9]{64}$/);
  return value;
}
const old = await fixture(oldManifest, oldDigest, false);
const current = await fixture(newManifest, newDigest, true);
assert.notEqual(old.installerSha256, current.installerSha256);
assert.notEqual(old.sourceHead, current.sourceHead);
const priorInstall = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
  String.raw`$ErrorActionPreference='Stop';
   if (Get-Process -Name PawTalk -ErrorAction SilentlyContinue) { exit 2 }
   $items = @(Get-ItemProperty -Path @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
     'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
     'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') -ErrorAction SilentlyContinue |
     Where-Object { $_.DisplayName -eq 'PawTalk' });
   if ($items.Count -ne 0) { exit 3 }`],
{ windowsHide: true, encoding: 'utf8', timeout: 10000, maxBuffer: 1024 * 1024 });
if (priorInstall.error) throw priorInstall.error;
assert.equal(priorInstall.status, 0,
  `Use a fresh disposable runner with no PawTalk process or registered installation: ${priorInstall.stderr}`);

// Every installation is hashed. The immutable, pinned ASAR bytes only need the
// expensive source-content walk once per fixture, even across downgrade cycles.
const verifiedAsarDigests = new Set();
const stage = name => {
  const { rss, heapUsed, external } = process.memoryUsage();
  console.log(`EAR14_STAGE ${name} rssMiB=${Math.round(rss / 1048576)} ` +
    `heapMiB=${Math.round(heapUsed / 1048576)} externalMiB=${Math.round(external / 1048576)}`);
};
async function verifyInstalled(packageDir, expected) {
  for (const [relative, digest] of Object.entries(expected.installedFiles)) {
    stage(`hash-${expected.direct ? 'direct' : 'legacy'}-${relative.replaceAll('/', '-')}`);
    assert.equal(await shaFile(safeInstallFile(packageDir, relative)), digest,
      `Installed ${relative} differs from pinned ${expected.direct ? 'new' : 'old'} fixture`);
  }
  if (!expected.direct) {
    assert.equal(await stat(path.join(packageDir, 'resources/pawtalk_friends_dpapi.node')).catch(() => null),
      null, 'Downgrade left a direct-DPAPI addon in the old installation');
  }
  const asarDigest = expected.installedFiles['resources/app.asar'];
  if (verifiedAsarDigests.has(asarDigest)) return;
  const archive = path.join(packageDir, 'resources/app.asar');
  // NSIS replaces this path in place. @electron/asar caches its header by path;
  // an old header would read new bytes at old offsets after an upgrade.
  uncache(archive);
  stage(`asar-list-${expected.direct ? 'direct' : 'legacy'}`);
  const entries = listPackage(archive);
  for (const name of [...sourceFiles, ...(expected.direct
    ? ['friends-protection.cjs', 'paw-lock-profile-migration.cjs'] : [])]) {
    stage(`asar-source-${expected.direct ? 'direct' : 'legacy'}-${name}`);
    const relative = `apps/client/windows/electron/${name}`;
    const matches = entries.filter(entry => entry.replace(/^[\\/]/, '').replaceAll('\\', '/') === relative);
    assert.equal(matches.length, 1, `Missing/duplicate ${relative} in installed ASAR`);
    const entry = matches[0].replace(/^[\\/]/, '');
    const info = statFile(archive, entry);
    assert.ok(info.size > 0 && info.size <= 1024 * 1024, `Oversized installed ASAR source ${relative}`);
    const source = execFileSync('git', ['show', `${expected.sourceHead}:${relative}`],
      { cwd: root, maxBuffer: 2 * 1024 * 1024 });
    const installed = extractFile(archive, entry);
    if (sha(installed) !== sha(source)) {
      let first = 0;
      while (first < Math.min(installed.length, source.length) && installed[first] === source[first]) first++;
      const start = Math.max(0, first - 16);
      const end = first + 32;
      throw new Error(`Installed ${relative} differs from source revision: ` +
        `installedBytes=${installed.length} sourceBytes=${source.length} firstDiff=${first} ` +
        `installedHex=${installed.subarray(start, end).toString('hex')} ` +
        `sourceHex=${source.subarray(start, end).toString('hex')}`);
    }
  }
  verifiedAsarDigests.add(asarDigest);
}
async function install(expected, packageDir, work) {
  // NSIS can start a previous uninstaller during an in-place transition.
  // Do not let a synchronous captured pipe consume unbounded parent memory.
  const child = spawn(expected.installer, ['/S', `/D=${packageDir}`], {
    cwd: work, windowsHide: true, stdio: 'ignore',
  });
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    child.kill();
  }, 120_000);
  try {
    const exitCode = await new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('close', resolve);
    });
    assert.equal(timedOut, false, 'NSIS installation timed out during an installed transition');
    assert.equal(exitCode, 0, `NSIS installation failed with exit code ${exitCode}`);
  } finally {
    clearTimeout(timer);
  }
}
const rootFile = profile => path.join(profile, 'credentials', sha(Buffer.from('pawtalk:friends:root:v1')) + '.secret');
const markerFile = (profile, id) => path.join(profile, 'credentials',
  sha(Buffer.from(`pawtalk:paw-lock-registered:v1:${id}`)) + '.secret');
const communityOrigin = 'https://ear14-community.invalid';
const communityFile = profile => path.join(profile, 'credentials', sha(Buffer.from(communityOrigin)) + '.secret');
const storageFile = (profile, id) => path.join(profile, 'messenger', id, 'storage.key');
const databaseFile = (profile, id) => path.join(profile, 'messenger', id, 'messenger.db');
const localStateFile = profile => path.join(profile, 'Local State');
const kind = bytes => bytes.subarray(0, 21).toString('ascii') === 'PAWTALK-FRIENDS-DPAPI' ? 'direct' :
  bytes.subarray(0, 3).toString('ascii') === 'v10' ? 'legacy' : 'unknown';

async function launch(packageDir, profile, action, id, direct) {
  const env = { ...process.env };
  delete env.ELECTRON_RUN_AS_NODE;
  delete env.PAWTALK_DEV_URL;
  delete env.PAWTALK_FRIENDS_STOCK_QA;
  delete env.PAWTALK_FRIENDS_PRODUCTION_STAGE;
  delete env.PAWTALK_EAR14_INSTALLED_QA;
  env.PAWTALK_EAR14_POLICY_QA = '1';
  const child = spawn(path.join(packageDir, 'PawTalk.exe'), ['--smoke', '--inspect=127.0.0.1:0',
    '--ear14-qa-policy', '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0',
    `--user-data-dir=${profile}`],
  { cwd: packageDir, env, windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'] });
  let stderr = '';
  let mainEndpoint;
  let browserEndpoint;
  child.stderr.on('data', bytes => {
    const combined = stderr + bytes.toString();
    mainEndpoint ??= combined.match(/Debugger listening on (ws:\/\/127\.0\.0\.1:\d+\/[a-f0-9-]+)/)?.[1];
    browserEndpoint ??= combined.match(/DevTools listening on (ws:\/\/127\.0\.0\.1:\d+\/devtools\/browser\/[a-f0-9-]+)\r?\n/)?.[1];
    stderr = combined.slice(-4096);
  });
  let page;
  let pageSocket;
  let nextId = 0;
  async function connect(url) {
    const socket = new WebSocket(url);
    await new Promise((resolve, reject) => {
      socket.addEventListener('open', resolve, { once: true });
      socket.addEventListener('error', reject, { once: true });
    });
    return socket;
  }
  async function rpc(socket, method, params = {}) {
    const id = ++nextId;
    const reply = await new Promise((resolve, reject) => {
      const finish = (error, value) => {
        clearTimeout(timer); socket.removeEventListener('message', onMessage);
        socket.removeEventListener('close', onClose);
        if (error) reject(error); else resolve(value);
      };
      const onClose = () => finish(new Error('Inspector closed'));
      const onMessage = event => {
        const message = JSON.parse(event.data);
        if (message.id !== id) return;
        finish(message.error ? new Error(JSON.stringify(message.error)) : null, message.result);
      };
      const timer = setTimeout(() => finish(new Error('Inspector timed out')), 20000);
      socket.addEventListener('message', onMessage);
      socket.addEventListener('close', onClose, { once: true });
      socket.send(JSON.stringify({ id, method, params }));
    });
    if (reply.exceptionDetails) throw new Error(JSON.stringify(reply.exceptionDetails));
    return reply;
  }
  async function evaluate(socket, expression) {
    const reply = await rpc(socket, 'Runtime.evaluate', {
      expression, awaitPromise: true, returnByValue: true,
    });
    return reply.result.value;
  }
  async function main(expression) {
    assert.ok(mainEndpoint, `Main inspector unavailable: ${stderr}`);
    const socket = await connect(mainEndpoint);
    try { return await evaluate(socket, expression); }
    finally { socket.close(); }
  }
  async function requestNormalQuit() {
    assert.ok(mainEndpoint, 'Main inspector unavailable for normal shutdown');
    const socket = await connect(mainEndpoint);
    try {
      socket.send(JSON.stringify({ id: ++nextId, method: 'Runtime.evaluate', params: {
        expression: "process.mainModule.require('electron').app.quit()",
        awaitPromise: false, returnByValue: true,
      } }));
      // Electron may wait for an attached inspector to disconnect before exit.
      await new Promise(resolve => setTimeout(resolve, 1000));
    } finally { socket.close(); }
  }
  try {
    const deadline = Date.now() + 45000;
    while (Date.now() < deadline) {
      if (child.exitCode !== null) throw new Error(`Installed client exited: ${stderr}`);
      try {
        // Chromium can start its debugging listener even when Windows denies
        // writing DevToolsActivePort in a profile reused after reinstall.
        // Use only the endpoint printed by this exact process, never a stale
        // profile file left by the preceding installed version.
        if (!browserEndpoint) throw new Error('Waiting for this browser endpoint');
        const port = new URL(browserEndpoint).port;
        const response = await fetch(`http://127.0.0.1:${Number(port)}/json/list`,
          { signal: AbortSignal.timeout(1500) });
        page = (await response.json()).find(item => item.type === 'page' && item.url.startsWith('file:'));
        if (page) break;
      } catch { /* Wait for the disposable profile. */ }
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.ok(page, `Installed Client window did not load: ${stderr}`);
    pageSocket = await connect(page.webSocketDebuggerUrl);
    const installedWindow = await main(`(()=>{const window=process.mainModule.require('electron').BrowserWindow.getAllWindows()[0];
      window.restore();window.show();window.focus();return {pid:process.pid,visible:window.isVisible(),
        minimized:window.isMinimized(),focused:window.isFocused()}})()`);
    assert.equal(installedWindow.visible, true, `Installed Client window remained hidden: ${JSON.stringify(installedWindow)}`);
    assert.equal(installedWindow.minimized, false, `Installed Client window remained minimized: ${JSON.stringify(installedWindow)}`);
    assert.ok(Number.isInteger(installedWindow.pid) && installedWindow.pid > 0);
    await requireInstalledMainForeground({
      bringToFront: () => rpc(pageSocket, 'Page.bringToFront'),
      focusDocument: () => evaluate(pageSocket, 'window.focus()'),
      documentFocused: () => evaluate(pageSocket, 'document.visibilityState === "visible" && document.hasFocus()'),
      windowActive: () => evaluate(pageSocket, 'window.desktop.windowActive()'),
      activateWindow() {
        const command = `$shell = New-Object -ComObject WScript.Shell;
          $deadline = [DateTime]::UtcNow.AddSeconds(3);
          do {
            if ($shell.AppActivate(${installedWindow.pid}) -or $shell.AppActivate('PawTalk')) { exit 0 }
            Start-Sleep -Milliseconds 100
          } while ([DateTime]::UtcNow -lt $deadline)
          exit 1`;
        const result = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command],
          { windowsHide: true, encoding: 'utf8', timeout: 10000 });
        if (result.error) throw result.error;
        assert.equal(result.status, 0, `Could not activate installed Client: ${JSON.stringify(installedWindow)} ${result.stderr}`);
      },
    });
    let access;
    const accessDeadline = Date.now() + 30000;
    do {
      access = await evaluate(pageSocket, 'window.desktop?.getFriendsSystemAccess?.().catch(e => String(e))');
      if (access === 'available' || action === 'paw-locked' && access === 'paw-locked') break;
      await new Promise(resolve => setTimeout(resolve, 100));
    } while (Date.now() < accessDeadline);
    // Older builds predate Paw Lock and may report system access available even
    // though their safeStorage provider correctly rejects a direct-DPAPI root.
    let legacyProbe = null;
    if (access !== 'available' && action === 'read') {
      legacyProbe = await main(`(async()=>{
        const req=process.mainModule.require.bind(process.mainModule);
        const fs=req('node:fs');const path=req('node:path');const {app,safeStorage}=req('electron');
        async function readable(file){try{
          const value=await safeStorage.decryptStringAsync(fs.readFileSync(file));
          return typeof value?.result==='string'?'yes':'invalid-result';
        }catch(error){return typeof error?.code==='string'&&/^[A-Z0-9_]{1,64}$/.test(error.code)
          ? error.code:'failed';}}
        return {available:await safeStorage.isAsyncEncryptionAvailable(),
          profilePathMatches:app.getPath('userData')===${JSON.stringify(profile)},
          localStatePresent:fs.existsSync(path.join(app.getPath('userData'),'Local State')),
          friends:await readable(${JSON.stringify(rootFile(profile))}),
          community:await readable(${JSON.stringify(communityFile(profile))})};
      })()`).catch(error => ({ probe: error?.message === 'Inspector timed out' ? 'inspector-timeout'
        : error?.message === 'Inspector closed' ? 'inspector-closed'
          : error?.message?.startsWith('Main inspector unavailable:') ? 'main-endpoint-unavailable'
            : 'runtime-exception' }));
    }
    if (action !== 'denied' && action !== 'paw-locked') assert.equal(access, 'available', `Friends system access unavailable: ${access}; ` +
      JSON.stringify({ policy: stderr.split(/\r?\n/).filter(line => line.includes('EAR14_POLICY ')).slice(-4),
        legacyProbe }));
    const identity = await evaluate(pageSocket, action === 'create'
      ? 'window.desktop.createFriendsIdentity().then(v=>({ok:true,id:v?.profileId}),e=>({ok:false,error:String(e)}))'
      : 'window.desktop.getFriendsIdentity().then(v=>({ok:true,id:v?.profileId}),e=>({ok:false,error:String(e)}))');
    if (action === 'create') assert.match(identity.id ?? '', /^[a-f0-9]{64}$/);
    else if (action === 'read') assert.deepEqual(identity, { ok: true, id });
    if (action === 'paw-locked') {
      assert.equal(access, 'paw-locked', 'Enabled Paw Lock opened without qualified Windows Hello');
      assert.equal(identity.ok, false, 'Locked installed Client exposed its Friends identity');
      assert.match(identity.error ?? '', /PAW_ACCESS_CLOSED/);
      const community = await main(`(async()=>{
        const req=process.mainModule.require.bind(process.mainModule);
        const path=req('node:path'); const {app,safeStorage}=req('electron');
        const {CredentialStore}=req(path.join(app.getAppPath(),'apps/client/windows/electron/credentials.cjs'));
        const store=new CredentialStore(path.join(app.getPath('userData'),'credentials'),{
          isEncryptionAvailable:()=>safeStorage.isAsyncEncryptionAvailable(),
          encryptString:value=>safeStorage.encryptStringAsync(value),
          decryptString:async bytes=>(await safeStorage.decryptStringAsync(bytes)).result});
        return await store.load(${JSON.stringify(communityOrigin)},{required:true});
      })()`);
      assert.equal(community, 'ear14 synthetic Community credential');
      return { identity, access, operations: { community: true, storage: false } };
    }
    if (action === 'create') {
      const afterCreate = await evaluate(pageSocket,
        'window.desktop.getFriendsSystemAccess().catch(e => String(e))');
      assert.equal(afterCreate, 'available', 'Fresh profile Paw Lock setup did not complete');
    }
    const operations = await main(`(async()=>{
      const req=process.mainModule.require.bind(process.mainModule);
      const path=req('node:path'); const {app,safeStorage}=req('electron');
      const {CredentialStore}=req(path.join(app.getAppPath(),'apps/client/windows/electron/credentials.cjs'));
      const community=new CredentialStore(path.join(app.getPath('userData'),'credentials'),{
        isEncryptionAvailable:()=>safeStorage.isAsyncEncryptionAvailable(),
        encryptString:value=>safeStorage.encryptStringAsync(value),
        decryptString:async bytes=>(await safeStorage.decryptStringAsync(bytes)).result});
      try {
        if (${JSON.stringify(action)}==='create') await community.save(${JSON.stringify(communityOrigin)},'ear14 synthetic Community credential');
        const saved=await community.load(${JSON.stringify(communityOrigin)},{required:true});
        if (saved!=='ear14 synthetic Community credential') return {community:false};
        if (!${JSON.stringify(id || '')} && ${JSON.stringify(action)}!=='create') return {community:true};
        const profileId=${JSON.stringify(id || '')} || ${JSON.stringify(identity.id || '')};
        const {DMStorageKeyProvider}=req(path.join(app.getAppPath(),'apps/client/windows/electron/dm-storage-keys.cjs'));
        const protection=${direct ? `req(path.join(app.getAppPath(),'apps/client/windows/electron/friends-protection.cjs')).createFriendsProtection({native:req(path.join(process.resourcesPath,'pawtalk_friends_dpapi.node')),legacy:safeStorage,scope:'storage:'+profileId})` : 'safeStorage'};
        const provider=new DMStorageKeyProvider({root:path.join(app.getPath('userData'),'messenger'),safeStorage:protection,newProtection:${direct}});
        const storage=req(path.join(process.resourcesPath,'pawtalk_dm_storage.node'));
        let connection;
        try {
          await provider.${action === 'create' ? 'initialize' : 'open'}(profileId,async ({databasePath,key})=>{
            connection=await storage.open(databasePath,key,${JSON.stringify(action === 'create' ? 'initialize' : 'open')});
          });
          return {community:true,storage:true};
        } catch(e) {return {community:true,storage:false,code:e?.code??null};}
        finally {await connection?.close();}
      } catch(e) {return {community:false,code:e?.code??null};}
    })()`);
    return { identity, operations };
  } finally {
    pageSocket?.close();
    if (child.exitCode === null && child.signalCode === null) {
      const closed = new Promise(resolve => child.once('exit', resolve));
      // The legacy v10 fixture must finish its first normal shutdown. An
      // immediate app.exit() can discard Chromium's newly generated Local
      // State key after the encrypted credential file has already been saved.
      try { await requestNormalQuit(); }
      catch { /* Forced cleanup below still fails this installed transition. */ }
      // Packaged Main permits up to 15 seconds for bounded shutdown cleanup.
      await Promise.race([closed, new Promise(resolve => setTimeout(resolve, 20_000))]);
      let forced = false;
      if (child.exitCode === null) {
        forced = true;
        const killed = spawnSync('taskkill.exe', ['/PID', String(child.pid), '/T', '/F'],
          { windowsHide: true, encoding: 'utf8', timeout: 10000 });
        if (killed.error) throw killed.error;
        await Promise.race([closed, new Promise(resolve => setTimeout(resolve, 5000))]);
        assert.notEqual(child.exitCode, null, `Disposable Client process remained active: ${stderr}`);
      }
      assert.equal(forced, false, `Installed Client did not finish its normal shutdown: ${stderr}`);
    }
  }
}

const work = await mkdtemp(path.join(process.env.RUNNER_TEMP, `pawtalk-ear14-installed-${randomUUID().slice(0, 8)}-`));
const installation = path.join(work, 'installed');
const legacyProfile = path.join(work, 'legacy-profile');
const directProfile = path.join(work, 'direct-profile');
try {
  // Both cycles use one actual NSIS target, exercising install over install.
  stage('legacy-install');
  await install(old, installation, work); stage('legacy-installed'); await verifyInstalled(installation, old);
  stage('legacy-create');
  const legacy = await launch(installation, legacyProfile, 'create', null, false);
  assert.equal(legacy.identity.ok, true); assert.deepEqual(legacy.operations, { community: true, storage: true });
  const legacyRoot = await readFile(rootFile(legacyProfile));
  const legacyCommunity = await readFile(communityFile(legacyProfile));
  const legacyStorage = await readFile(storageFile(legacyProfile, legacy.identity.id));
  const legacyLocalState = await readFile(localStateFile(legacyProfile)).catch(error => {
    if (error.code === 'ENOENT') return null;
    throw error;
  });
  assert.ok(legacyLocalState?.length, 'Legacy safeStorage Local State was not persisted before upgrade');
  assert.equal(kind(legacyRoot), 'legacy'); assert.equal(kind(legacyStorage), 'legacy');
  stage('direct-upgrade');
  await install(current, installation, work); stage('direct-installed'); await verifyInstalled(installation, current);
  assert.equal(sha(await readFile(rootFile(legacyProfile))), sha(legacyRoot), 'Installer changed legacy Friends root');
  assert.equal(sha(await readFile(communityFile(legacyProfile))), sha(legacyCommunity), 'Installer changed Community credential');
  assert.equal(sha(await readFile(storageFile(legacyProfile, legacy.identity.id))), sha(legacyStorage),
    'Installer changed legacy storage key');
  const upgradedLocalState = await readFile(localStateFile(legacyProfile)).catch(error => {
    if (error.code === 'ENOENT') return null;
    throw error;
  });
  assert.equal(upgradedLocalState === null, legacyLocalState === null, 'Installer changed Local State presence');
  if (legacyLocalState !== null) assert.equal(sha(upgradedLocalState), sha(legacyLocalState),
    'Installer changed legacy Local State');
  stage('legacy-read-on-direct');
  const upgraded = await launch(installation, legacyProfile, 'read', legacy.identity.id, true);
  assert.equal(upgraded.identity.ok, true); assert.deepEqual(upgraded.operations, { community: true, storage: true });
  assert.deepEqual(await readFile(rootFile(legacyProfile)), legacyRoot);
  assert.deepEqual(await readFile(storageFile(legacyProfile, legacy.identity.id)), legacyStorage);
  assert.deepEqual(await readFile(communityFile(legacyProfile)), legacyCommunity);
  stage('direct-create');
  const direct = await launch(installation, directProfile, 'create', null, true);
  assert.equal(direct.identity.ok, true); assert.deepEqual(direct.operations, { community: true, storage: true });
  const directRoot = await readFile(rootFile(directProfile));
  const directCommunity = await readFile(communityFile(directProfile));
  const directStorage = await readFile(storageFile(directProfile, direct.identity.id));
  const directDb = await shaFile(databaseFile(directProfile, direct.identity.id));
  assert.equal(kind(directRoot), 'direct'); assert.equal(kind(directStorage), 'direct');
  const directMarker = await readFile(markerFile(directProfile, direct.identity.id));
  assert.equal(kind(directMarker), 'direct');
  // This restrictive policy is injected only into the disposable installed QA
  // profile. The real enablement path still requires an interactive Hello result.
  const directPawSetting = path.join(directProfile, 'paw-lock', `${direct.identity.id}.json`);
  const directOffSetting = await readFile(directPawSetting);
  await writeFile(directPawSetting, JSON.stringify({ version: 1, profileId: direct.identity.id,
    setting: 'on', idleMinutes: 5 }));
  const directOnSetting = await readFile(directPawSetting);
  stage('legacy-downgrade');
  await install(old, installation, work); stage('legacy-reinstalled'); await verifyInstalled(installation, old);
  stage('legacy-read-on-legacy');
  const oldLegacy = await launch(installation, legacyProfile, 'read', legacy.identity.id, false);
  assert.equal(oldLegacy.identity.ok, true); assert.deepEqual(oldLegacy.operations, { community: true, storage: true });
  assert.deepEqual(await readFile(rootFile(legacyProfile)), legacyRoot);
  assert.deepEqual(await readFile(storageFile(legacyProfile, legacy.identity.id)), legacyStorage);
  assert.deepEqual(await readFile(communityFile(legacyProfile)), legacyCommunity);
  stage('direct-denied-on-legacy');
  const denied = await launch(installation, directProfile, 'denied', direct.identity.id, false);
  assert.equal(denied.identity.ok, false, 'Old installed Client opened direct-DPAPI Friends root');
  assert.match(denied.identity.error ?? '', /FRIENDS_IDENTITY_UNAVAILABLE|PAW_ACCESS_CLOSED/);
  assert.equal(denied.operations.community, true);
  assert.equal(denied.operations.storage, false, 'Old installed Client opened direct-DPAPI storage key');
  assert.ok(['DM_STORAGE_RECOVERY_REQUIRED', 'DM_STORAGE_UNAVAILABLE'].includes(denied.operations.code));
  assert.deepEqual(await readFile(rootFile(directProfile)), directRoot);
  assert.deepEqual(await readFile(markerFile(directProfile, direct.identity.id)), directMarker);
  assert.deepEqual(await readFile(storageFile(directProfile, direct.identity.id)), directStorage);
  assert.deepEqual(await readFile(communityFile(directProfile)), directCommunity);
  assert.equal(await shaFile(databaseFile(directProfile, direct.identity.id)), directDb);
  stage('direct-reinstall');
  await install(current, installation, work); stage('direct-reinstalled'); await verifyInstalled(installation, current);
  stage('direct-paw-lock-after-rollback');
  const lockedAfterRollback = await launch(installation, directProfile, 'paw-locked', direct.identity.id, true);
  assert.deepEqual(lockedAfterRollback.operations, { community: true, storage: false });
  assert.deepEqual(await readFile(directPawSetting), directOnSetting,
    'Installed rollback cycle changed the enabled Paw policy');
  assert.deepEqual(await readFile(rootFile(directProfile)), directRoot);
  assert.deepEqual(await readFile(markerFile(directProfile, direct.identity.id)), directMarker);
  await writeFile(directPawSetting, directOffSetting);
  stage('direct-reopen');
  const reopened = await launch(installation, directProfile, 'read', direct.identity.id, true);
  assert.equal(reopened.identity.ok, true); assert.deepEqual(reopened.operations, { community: true, storage: true });
  assert.deepEqual(await readFile(rootFile(directProfile)), directRoot);
  assert.deepEqual(await readFile(markerFile(directProfile, direct.identity.id)), directMarker);
  assert.deepEqual(await readFile(storageFile(directProfile, direct.identity.id)), directStorage);
  assert.deepEqual(await readFile(communityFile(directProfile)), directCommunity);
  stage('complete');
  console.log(JSON.stringify({ result: 'EAR14_INSTALLED_NSIS_UPGRADE_DOWNGRADE_PASS',
    oldInstallerSha256: old.installerSha256, newInstallerSha256: current.installerSha256,
    oldSource: old.sourceHead, newSource: current.sourceHead,
    installed: true, legacyPreserved: true, directDeniedOnDowngrade: true,
    directReopened: true, pawLockPreservedAcrossRollback: true,
    communityPreserved: true, storageKeyQualified: true }));
} finally {
  assert.equal(path.dirname(work), process.env.RUNNER_TEMP);
  assert.match(path.basename(work), /^pawtalk-ear14-installed-[a-f0-9]{8}-/);
  await rm(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}
