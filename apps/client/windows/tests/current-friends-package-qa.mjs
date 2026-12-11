import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile, mkdtemp, rm, stat, writeFile } from 'node:fs/promises';
import { extractFile } from '@electron/asar';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const root = path.resolve(import.meta.dirname, '../../../..');
const qaRoot = path.join(root, 'plans/friends-dm/current-source-package-qa');
const run = path.resolve(process.argv[2] || '');
assert.equal(path.dirname(run), qaRoot);
assert.match(path.basename(run), /^run-[a-f0-9]{32}$/);
const manifest = JSON.parse(await readFile(path.join(run, 'manifest.json')));
assert.match(manifest.sourceHead, /^[a-f0-9]{40}$/);
assert.equal(manifest.qaOnly, true);
const project = path.join(run, 'project');
const packageDir = path.join(run, 'output/win-unpacked');
assert.equal(manifest.packageDir, packageDir);
const archive = path.join(packageDir, 'resources/app.asar');
const asarFile = relative => extractFile(archive, path.join(...relative.split('/')));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const hash = async file => sha(await readFile(file));
assert.equal(await hash(archive), manifest.appAsarSha256);
assert.equal(await hash(path.join(run, 'source.tar')), manifest.sourceArchiveSha256);
assert.equal(await hash(path.join(packageDir, 'resources/pawtalk.node')), manifest.ordinaryAddonSha256);
assert.equal(await hash(path.join(packageDir, 'resources/pawtalk_dm_storage.node')), manifest.sqlcipherAddonSha256);
const signalRelative = 'node_modules/@signalapp/libsignal-client-win32/prebuilds/win32-x64/@signalapp+libsignal-client.node';
assert.equal(await hash(path.join(packageDir, 'resources/app.asar.unpacked', signalRelative)), manifest.libsignalNativeSha256);
assert.equal(JSON.parse(asarFile('package.json')).main, 'apps/client/windows/electron/main.cjs');
assert.equal(JSON.parse(asarFile('node_modules/@signalapp/libsignal-client/package.json')).version, '0.108.7');
assert.equal(JSON.parse(asarFile('node_modules/@signalapp/libsignal-client-win32/package.json')).version, '0.108.7');
const packed = ['apps/client/windows/electron/main.cjs', 'apps/client/windows/electron/preload.cjs',
  'apps/client/windows/dist/index.html', 'shared/en.json', 'THIRD_PARTY_NOTICES.md'];
for (const name of packed) {
  assert.equal(sha(asarFile(name)), await hash(path.join(project, name)), name);
}
assert.equal(await hash(path.join(project, 'apps/client/windows/dist/index.html')), manifest.rendererIndexSha256);
assert.match(asarFile('apps/client/windows/electron/main.cjs').toString(),
  /if \(app\.isPackaged \|\| bootstrapStarted \|\| developmentFriendsMessaging/);

const home = await mkdtemp(path.join(run, 'stock-home-'));
assert.equal(path.dirname(home), run);
assert.match(path.basename(home), /^stock-home-/);
await writeFile(path.join(home, 'update-settings.json'), JSON.stringify({ enabled: false }));
const exe = path.join(packageDir, 'PawTalk Current Friends QA.exe');
const env = { ...process.env };
delete env.ELECTRON_RUN_AS_NODE;
delete env.PAWTALK_DEV_URL;
const argv = ['--smoke', '--disable-background-networking', '--disable-gpu',
  `--user-data-dir=${home}`, '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0'];
const child = spawn(exe, argv, { env, windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'] });
let stderr = '';
child.stderr.on('data', chunk => { stderr = (stderr + chunk.toString()).slice(-1024); });
const closed = new Promise(resolve => child.once('close', (code, signal) => resolve({ code, signal })));
let socket;
let result;
try {
  let page;
  for (const deadline = Date.now() + 20000; Date.now() < deadline && !page;) {
    if (child.exitCode !== null) throw new Error('Packaged Paw exited before its renderer opened');
    try {
      const port = Number((await readFile(path.join(home, 'DevToolsActivePort'), 'utf8')).split(/\r?\n/, 1)[0]);
      const pages = await (await fetch(`http://127.0.0.1:${port}/json/list`, { signal: AbortSignal.timeout(1000) })).json();
      page = pages.find(candidate => candidate.type === 'page' && candidate.url.startsWith('file:'));
    } catch { /* The local debugger is still starting. */ }
    if (!page) await delay(100);
  }
  assert.ok(page, 'stock renderer did not open: ' + stderr);
  socket = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, { once: true });
    socket.addEventListener('error', reject, { once: true });
  });
  let serial = 0;
  const pending = new Map();
  socket.addEventListener('message', event => {
    const reply = JSON.parse(event.data);
    const callback = pending.get(reply.id);
    if (callback) { pending.delete(reply.id); callback(reply); }
  });
  async function rpc(method, params = {}) {
    const id = ++serial;
    let timer;
    try {
      const answer = await Promise.race([
        new Promise(resolve => { pending.set(id, resolve); socket.send(JSON.stringify({ id, method, params })); }),
        new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('CDP ' + method + ' timeout')), 5000); }),
      ]);
      assert.equal(answer.error, undefined);
      return answer.result;
    } finally { clearTimeout(timer); pending.delete(id); }
  }
  async function evaluate(expression) {
    const result = await rpc('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    assert.equal(result.exceptionDetails, undefined, 'stock renderer expression failed');
    return result.result.value;
  }
  async function until(expression, label) {
    for (const deadline = Date.now() + 12000; Date.now() < deadline;) {
      try { if (await evaluate(expression)) return; } catch { /* Initial navigation can replace the execution context. */ }
      await delay(100);
    }
    throw new Error(label);
  }
  await until('typeof window.desktop?.capabilities === "function"', 'stock preload unavailable');
  const wake = spawn(exe, argv.slice(0, -2), { env, windowsHide: true, stdio: 'ignore' });
  const wakeExit = await new Promise(resolve => wake.once('close', resolve));
  assert.equal(wakeExit, 0, 'second instance did not wake the private window');
  await rpc('Page.bringToFront');
  await evaluate('window.focus()');
  await until('document.hasFocus() && !document.hidden', 'stock Paw was not foreground');
  assert.deepEqual(await evaluate('window.desktop.capabilities()'),
    { native: true, platform: 'win32', packaged: true, secureStorage: true });
  assert.equal(await evaluate('typeof window.require'), 'undefined');
  await until('window.desktop.getFriendsSystemAccess().then(value => value === "available")', 'Friends access unavailable');
  assert.equal(await evaluate('window.desktop.getFriendsIdentity()'), null);
  const created = await evaluate('window.desktop.createFriendsIdentity()');
  assert.match(created.profileId, /^[a-f0-9]{64}$/);
  assert.equal((await evaluate('window.desktop.getFriendsIdentity()')).profileId, created.profileId);
  assert.deepEqual(await evaluate(`window.desktop.friendsFirstDeviceSetupPreview(${JSON.stringify(created.profileId)})`),
    { status: 'policy-required' });
  assert.deepEqual(await evaluate("window.desktop.friendsRelayEnrollmentPreview('a'.repeat(64))"),
    { status: 'unavailable' });
  await assert.rejects(stat(path.join(home, 'messenger', created.profileId, 'messenger.db')), { code: 'ENOENT' });
  await assert.rejects(stat(path.join(home, 'messenger', created.profileId, 'storage.key')), { code: 'ENOENT' });
  result = { result: 'PASS', sourceHead: manifest.sourceHead,
    packagedMain: true, nativeAudio: true, sqlcipherResourcePresent: true, libsignalResourcePresent: true,
    stockFirstDevicePolicy: 'policy-required', stockRelayEnrollment: 'unavailable', noFriendsDatabaseCreated: true,
    qaOnly: true };
} finally {
  socket?.close();
  if (child.exitCode === null) child.kill('SIGKILL');
  await closed;
  assert.equal(path.dirname(home), run);
  assert.match(path.basename(home), /^stock-home-/);
  await rm(home, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
  await assert.rejects(stat(home), { code: 'ENOENT' });
}
await writeFile(path.join(run, 'runtime-result.json'), JSON.stringify(result, null, 2) + '\n');
console.log(JSON.stringify(result));
