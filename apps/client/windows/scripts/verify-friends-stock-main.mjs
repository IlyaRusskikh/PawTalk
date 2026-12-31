import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { friendsStockProbeEnv } from './friends-stock-probe-env.mjs';
import { requireInstalledMainForeground } from './friends-stock-main-foreground.mjs';

// Hosted, unpublished installer QA: exercise the installed Main/preload IPC,
// not just isolated native imports. All profile data is synthetic and remains
// under the runner's temporary directory.
assert.equal(process.platform, 'win32');
assert.equal(process.arch, 'x64');
assert.equal(process.env.GITHUB_ACTIONS, 'true');
assert.equal(process.env.CI, 'true');
assert.equal(process.env.PAWTALK_FRIENDS_STOCK_QA, 'qualified-native-candidate');
const packageDir = path.resolve(process.argv[2] ?? '');
const profile = path.resolve(process.argv[3] ?? '');
const phase = process.argv[4] ?? 'initialize';
assert.ok(packageDir && profile && path.dirname(profile) !== profile);
assert.ok(['initialize', 'reopen', 'paw-locked'].includes(phase), 'Unknown installed Friends verification phase');
const env = friendsStockProbeEnv(process.env);
delete env.ELECTRON_RUN_AS_NODE;
delete env.PAWTALK_DEV_URL;
const child = spawn(path.join(packageDir, 'PawTalk.exe'), [
  '--smoke', '--friends-stock-qa-visible', '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0',
  `--user-data-dir=${profile}`,
], { cwd: packageDir, env, stdio: ['ignore', 'ignore', 'pipe'] });
let stderr = '';
let devtoolsPort;
child.stderr.on('data', bytes => {
  stderr = (stderr + bytes.toString()).slice(-16384);
  const listening = stderr.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\/devtools\/browser\//u);
  if (listening) devtoolsPort = Number(listening[1]);
});
let socket;
let sequence = 0;
const requests = new Map();
function rpc(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = ++sequence;
    const timer = setTimeout(() => { requests.delete(id); reject(new Error(`CDP ${method} timed out`)); }, 30_000);
    requests.set(id, { resolve: value => { clearTimeout(timer); resolve(value); },
      reject: error => { clearTimeout(timer); reject(error); } });
    socket.send(JSON.stringify({ id, method, params }));
  });
}
async function evaluate(expression) {
  const result = await rpc('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
  return result.result.value;
}
async function until(expression, description) {
  for (let i = 0; i < 300; i++) {
    try { if (await evaluate(expression)) return; } catch { /* Navigation or staged IPC may still be settling. */ }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`${description} did not become ready: ${stderr}`);
}
try {
  let target;
  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`Installed Client exited (${child.exitCode}): ${stderr}`);
    try {
      // Reusing the profile after a process exit may leave DevToolsActivePort
      // locked by Chromium helpers. The new Main reports its own ephemeral port.
      if (!devtoolsPort) throw new Error('Waiting for installed Main DevTools listener');
      const response = await fetch(`http://127.0.0.1:${devtoolsPort}/json/list`, { signal: AbortSignal.timeout(1500) });
      target = (await response.json()).find(item => item.type === 'page' && item.url.startsWith('file:'));
      if (target) break;
    } catch { /* Wait for the private profile to launch. */ }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.ok(target, `Installed Client window did not load: ${stderr}`);
  socket = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, { once: true });
    socket.addEventListener('error', reject, { once: true });
  });
  socket.addEventListener('message', event => {
    const message = JSON.parse(event.data);
    const request = requests.get(message.id);
    if (!request) return;
    requests.delete(message.id);
    if (message.error) request.reject(new Error(JSON.stringify(message.error)));
    else request.resolve(message.result);
  });
  await until('typeof window.desktop?.capabilities === "function"', 'Community preload');
  await evaluate('window.__friendsStockFocusEvents = []; window.desktop.onWindowActive(active => ' +
    'window.__friendsStockFocusEvents.push(active)); true');
  const capabilities = await evaluate('window.desktop.capabilities()');
  assert.equal(capabilities.packaged, true);
  async function focusInstalledClient() {
    return requireInstalledMainForeground({
      bringToFront: () => rpc('Page.bringToFront'),
      focusDocument: () => evaluate('window.focus()'),
      documentFocused: () => evaluate('document.visibilityState === "visible" && document.hasFocus()'),
      windowActive: () => evaluate('window.desktop.windowActive()'),
      activateWindow() {
        // AppActivate targets the actual installed Main process. The renderer's
        // document.hasFocus() alone cannot satisfy Main's foreground gate.
        const command = `$shell = New-Object -ComObject WScript.Shell; if (-not $shell.AppActivate(${child.pid})) { exit 1 }`;
        const result = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command],
          { windowsHide: true, encoding: 'utf8', timeout: 10_000 });
        if (result.error) throw result.error;
        assert.equal(result.status, 0, `Could not activate installed Client window: ${result.stderr}`);
      },
    });
  }
  try {
    await focusInstalledClient();
  } catch (error) {
    const state = await evaluate('(async () => ({ nativeActive: await window.desktop.windowActive(), ' +
      'documentVisible: document.visibilityState, documentFocused: document.hasFocus(), ' +
      'focusEvents: window.__friendsStockFocusEvents }))()').catch(() => null);
    throw new Error(`${error.message}: ${JSON.stringify({ state, mainStderr: stderr })}`);
  }
  try {
    const expectedAccess = phase === 'paw-locked' ? 'paw-locked' : 'available';
    await until(`window.desktop.getFriendsSystemAccess().then(state => state === ${JSON.stringify(expectedAccess)})`,
      'Friends staged access');
    if (phase !== 'paw-locked') await until('window.desktop.getFriendsIdentity().then(()=>true,()=>false)', 'Friends staged IPC');
  } catch (error) {
    const state = await evaluate('(async () => ({ access: await window.desktop.getFriendsSystemAccess(), ' +
      'nativeActive: await window.desktop.windowActive(), documentVisible: document.visibilityState, ' +
      'documentFocused: document.hasFocus(), focusEvents: window.__friendsStockFocusEvents }))()').catch(() => null);
    throw new Error(`${error.message}: ${JSON.stringify({ phase, processId: child.pid, devtoolsPort, state })}`);
  }
  async function inspectRenderedFriendsProfile(profileId) {
    await until('Boolean(document.querySelector(".friends-workspace .home-friends-profile"))',
      'rendered Friends workspace');
    await until('Boolean(document.querySelector(".friends-nav-profile"))', 'Friends profile navigation');
    await evaluate('document.querySelector(".friends-nav-profile")?.click(); true');
    await until(`Array.from(document.querySelectorAll('.home-friends-profile input[readonly]'))` +
      `.some(input => input.value === ${JSON.stringify(profileId)})`, 'rendered Friends profile identity');
    const observed = await evaluate(`(() => {
      const section = document.querySelector('.friends-workspace .home-friends-profile');
      return { heading: section?.querySelector('h1')?.textContent?.trim() || '',
        profileIdVisible: Array.from(section?.querySelectorAll('input[readonly]') || [])
          .some(input => input.value === ${JSON.stringify(profileId)}),
        statusCount: section?.querySelectorAll('[role="status"]').length || 0 };
    })()`);
    assert.ok(observed.heading, 'Installed Friends profile heading is empty');
    assert.equal(observed.profileIdVisible, true);
    return observed;
  }
  if (phase === 'paw-locked') {
    assert.match(process.argv[5] ?? '', /^[a-f0-9]{64}$/u);
    await until('Boolean(document.querySelector(".friends-access-gate")) && ' +
      '!document.querySelector(".friends-workspace")', 'rendered Paw access gate');
    const observed = await evaluate(`(async () => ({
      access: await window.desktop.getFriendsSystemAccess(),
      identityDenied: await window.desktop.getFriendsIdentity().then(() => false, () => true),
      historyDenied: await window.desktop.listFriendsConversations().then(
        value => value?.status === 'locked' && Object.keys(value).length === 1, () => true),
      settingsDenied: await window.desktop.getPawLockSettings().then(() => false, () => true),
      unlockResult: await window.desktop.unlockPaw(),
      accessAfterUnlock: await window.desktop.getFriendsSystemAccess(),
      privateWorkspace: !!document.querySelector('.friends-workspace'),
      accessGate: !!document.querySelector('.friends-access-gate'),
      communityPreload: typeof window.desktop.capabilities === 'function'
    }))()`);
    assert.deepEqual(observed, { access: 'paw-locked', identityDenied: true,
      historyDenied: true, settingsDenied: true, unlockResult: 'unavailable',
      accessAfterUnlock: 'paw-locked', privateWorkspace: false, accessGate: true, communityPreload: true });
    console.log(JSON.stringify({ result: 'FRIENDS_STOCK_INSTALLED_PAW_LOCKED_PASS',
      profileId: process.argv[5], ...observed }));
  } else if (phase === 'reopen') {
    assert.match(process.argv[5] ?? '', /^[a-f0-9]{64}$/u);
    await until(`window.desktop.getFriendsIdentity().then(identity => identity?.profileId === ${JSON.stringify(process.argv[5])})`,
      'Friends root after restart');
    const identity = await evaluate('window.desktop.getFriendsIdentity()');
    assert.equal(identity?.profileId, process.argv[5], 'Installed Friends root changed after restart');
    await until('window.desktop.getFriendsSystemAccess().then(state => state === "available")', 'Friends system access after restart');
    const reopened = await evaluate(`window.desktop.friendsFirstDeviceSetupPreview(${JSON.stringify(identity.profileId)})`);
    if (reopened?.status !== 'ready') {
      const state = await evaluate('(async () => ({ nativeActive: await window.desktop.windowActive(), ' +
        'access: await window.desktop.getFriendsSystemAccess(), documentVisible: document.visibilityState, ' +
        'documentFocused: document.hasFocus(), focusEvents: window.__friendsStockFocusEvents }))()').catch(() => null);
      assert.fail(`Installed first-device roster and Signal identity did not reopen after restart: ${JSON.stringify({ reopened, state, mainStderr: stderr })}`);
    }
    const renderedUI = await inspectRenderedFriendsProfile(identity.profileId);
    console.log(JSON.stringify({ result: 'FRIENDS_STOCK_INSTALLED_MAIN_REOPEN_PASS',
      communityPreload: true, profileId: identity.profileId, firstDeviceReady: true, renderedUI }));
  } else {
  assert.equal(await evaluate('window.desktop.getFriendsIdentity()'), null);
  const created = await evaluate('window.desktop.createFriendsIdentity()');
  assert.match(created?.profileId ?? '', /^[a-f0-9]{64}$/u);
  try {
    await until('window.desktop.getFriendsSystemAccess().then(state => state === "available")', 'Friends system access');
  } catch (error) {
    const state = await evaluate('window.desktop.getFriendsSystemAccess()').catch(() => 'unavailable');
    throw new Error(`${error.message}: ${state}`);
  }
  const preview = await evaluate(`window.desktop.friendsFirstDeviceSetupPreview(${JSON.stringify(created.profileId)})`);
  const foreground = await evaluate('({ visible: document.visibilityState, focused: document.hasFocus() })');
  const nativeActive = await evaluate('window.desktop.windowActive()');
  const focusEvents = await evaluate('window.__friendsStockFocusEvents');
  const access = await evaluate('window.desktop.getFriendsSystemAccess()');
  assert.equal(preview.status, 'setup-required',
    `installed Main first-device preview did not become ready: ${JSON.stringify({ access, foreground, nativeActive, focusEvents, mainStderr: stderr })}`);
  assert.match(preview.token ?? '', /^[a-f0-9]{32}$/u);
  // The actual Main confirmation is modal. Locate the native dialog for this
  // exact installed process before sending one user-equivalent approval.
  assert.equal(await evaluate(`window.__friendsStockSetup = window.desktop.friendsFirstDeviceSetupApply(${JSON.stringify(preview.token)}); true`),
    true);
  const approval = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', `
Add-Type @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class PawSetupDialog {
  delegate bool EnumWindow(IntPtr window, IntPtr state);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindow callback, IntPtr state);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder name, int capacity);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr window);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  public static IntPtr Find(int target) {
    IntPtr result = IntPtr.Zero;
    EnumWindows((window, state) => {
      GetWindowThreadProcessId(window, out uint process);
      var name = new StringBuilder(32);
      GetClassName(window, name, name.Capacity);
      if (process == (uint)target && name.ToString() == "#32770" && IsWindowVisible(window)) {
        result = window;
        return false;
      }
      return true;
    }, IntPtr.Zero);
    return result;
  }
}
'@
$targetPid = ${child.pid}
$deadline = [DateTime]::UtcNow.AddSeconds(15)
do {
  $dialog = [PawSetupDialog]::Find($targetPid)
  if ($dialog -ne [IntPtr]::Zero) { break }
  Start-Sleep -Milliseconds 100
} while ([DateTime]::UtcNow -lt $deadline)
if ($dialog -eq [IntPtr]::Zero) { throw 'Installed first-device confirmation dialog not found' }
$shell = New-Object -ComObject WScript.Shell
[void]$shell.AppActivate($targetPid)
[void][PawSetupDialog]::SetForegroundWindow($dialog)
if ([PawSetupDialog]::GetForegroundWindow() -ne $dialog) { throw 'Installed first-device dialog did not gain focus' }
Start-Sleep -Milliseconds 100
$shell.SendKeys('{TAB}{ENTER}')
`], { windowsHide: true, encoding: 'utf8', timeout: 20_000 });
  if (approval.error) throw approval.error;
  assert.equal(approval.status, 0, `Installed first-device confirmation failed: ${approval.stderr}`);
  const applied = await evaluate('window.__friendsStockSetup');
  assert.equal(applied?.status, 'ready', `Installed first-device setup failed: ${JSON.stringify({ applied, stderr })}`);
  const readyIdentity = await evaluate('window.desktop.getFriendsIdentity()');
  assert.equal(readyIdentity?.profileId, created.profileId,
    `Installed first-device setup did not leave its root readable: ${JSON.stringify({ applied, readyIdentity, stderr })}`);
  const rootFile = path.join(profile, 'credentials',
    `${createHash('sha256').update('pawtalk:friends:root:v1').digest('hex')}.secret`);
  const rootContainerDigestBeforeExit = createHash('sha256').update(await readFile(rootFile)).digest('hex');
  const markerFile = path.join(profile, 'credentials',
    `${createHash('sha256').update(`pawtalk:paw-lock-registered:v1:${created.profileId}`).digest('hex')}.secret`);
  const markerContainerDigestBeforeExit = createHash('sha256').update(await readFile(markerFile)).digest('hex');
  const renderedUI = await inspectRenderedFriendsProfile(created.profileId);
  console.log(JSON.stringify({ result: 'FRIENDS_STOCK_INSTALLED_MAIN_APPLY_PASS',
    communityPreload: true, profileId: created.profileId, stockPolicy: true, firstDeviceReady: true,
    rootContainerDigestBeforeExit, markerContainerDigestBeforeExit, renderedUI }));
  }
} finally {
  socket?.close();
  if (child.exitCode === null && child.signalCode === null) {
    // Terminate Chromium helpers with Main before reopening the same profile.
    // Killing only Main can leave the profile and its DevTools endpoint in use.
    const stopped = spawnSync('taskkill.exe', ['/PID', String(child.pid), '/T', '/F'],
      { windowsHide: true, encoding: 'utf8', timeout: 10_000 });
    if (stopped.error) throw stopped.error;
    await new Promise(resolve => {
      if (child.exitCode !== null || child.signalCode !== null) return resolve();
      const timer = setTimeout(() => { child.kill(); resolve(); }, 10_000);
      child.once('exit', () => { clearTimeout(timer); resolve(); });
    });
    assert.ok(child.exitCode !== null || child.signalCode !== null,
      `Installed Client did not exit before the next verification phase: ${stopped.stderr}`);
  }
}
