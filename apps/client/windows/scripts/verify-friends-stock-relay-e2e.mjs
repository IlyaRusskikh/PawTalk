import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { friendsStockProbeEnv } from './friends-stock-probe-env.mjs';
import { requireInstalledMainForeground } from './friends-stock-main-foreground.mjs';
import { verifyInstalledCommunityJoin } from './friends-stock-community-join-result.mjs';

// Go owns the authenticated Relay. The stock fixture issues invitations here;
// managed QA supplies invitations issued by the installed Manager and Server.
// Only invitation strings cross into the installed Client; neither Friends private root nor storage
// key is exported from, or injected into, either installed profile.
assert.equal(process.platform, 'win32');
assert.equal(process.arch, 'x64');
assert.equal(process.env.GITHUB_ACTIONS, 'true');
assert.equal(process.env.CI, 'true');
assert.equal(process.env.PAWTALK_FRIENDS_STOCK_QA, 'qualified-native-candidate');
assert.equal(process.env.PAWTALK_FRIENDS_STOCK_RELAY_E2E, '1');
const input = JSON.parse(readFileSync(0, 'utf8'));
const require = createRequire(import.meta.url);
assert.equal(input.profiles.length, 2);
assert.notEqual(input.profiles[0], input.profiles[1]);
assert.ok(input.installed && input.profiles.every(path.isAbsolute));
const managed = input.managed === true;
const publicationProbe = managed ? null : new URL(input.publicationProbe);
if (managed) {
  assert.equal(input.invitations?.length, 2);
  assert.equal(input.communityInvitations?.length, 2);
  assert.match(input.communityServerId ?? '', /^[a-f0-9]{32}$/u);
  assert.match(input.communityHostFingerprint ?? '', /^[a-f0-9]{64}$/u);
  const { parseCommonCommunityHostBundle } = require('../electron/friends-common-community-host-pin.cjs');
  const host = parseCommonCommunityHostBundle(input.communityHostBundle);
  assert.equal(host.scope.serverId, input.communityServerId);
  assert.equal(host.scope.relayId, input.relayId);
  assert.equal(host.scope.generationId, input.generationId);
  assert.equal(host.issuerKeyId, input.communityHostFingerprint);
  assert.ok(path.isAbsolute(input.barrierDir ?? ''), 'Managed QA requires a local admission barrier');
  assert.match(input.relayId ?? '', /^[a-f0-9]{64}$/u);
  assert.match(input.generationId ?? '', /^[a-f0-9]{64}$/u);
} else {
  assert.equal(publicationProbe.protocol, 'http:');
  assert.equal(publicationProbe.hostname, '127.0.0.1');
}
const { MembershipClient } = require('../electron/membership-client.cjs');
const { createProtectedRelayOperatorActions } = require('../electron/protected-relay-operator-ipc.cjs');
const { createPinnedFixtureFetch } = require('./protected-fixture-fetch.cjs');
const { decodeRelayInvitation } = require('../electron/relay-admission-invitation-wire.cjs');

const operator = managed ? null : new MembershipClient({
  credentials: { async load(key) { return key === 'pawtalk:identity:v2' ? JSON.stringify(input.credentials) : null; } },
  fetcher: createPinnedFixtureFetch(input.origin, input.certPem),
});
if (operator) operator.pinnedMembershipTransport = async () => ({ base: input.origin, fingerprint: input.fingerprint });
const operatorConnection = managed ? null : await operator.openProtectedRuntimeSession(input.serverId, input.cutoverDigest);
let copiedInvite;
const operatorActions = managed ? null : createProtectedRelayOperatorActions({ client: operator, getConnection: () => operatorConnection,
  authorize() {}, copyInvite(code) { copiedInvite = code; } });
const operatorCall = (action, fields = {}) => operatorActions['relay.operator.' + action]({ serverId: input.serverId, ...fields }, {});

async function eventually(work, ready, description, timeout = 60_000) {
  const end = Date.now() + timeout;
  let last;
  while (Date.now() < end) {
    try { last = await work(); if (ready(last)) return last; } catch (error) { last = error; }
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  throw new Error(`${description} timed out: ${last instanceof Error ? last.message : JSON.stringify(last)}`);
}

async function waitForRelayPublication(kind) {
  if (managed) return;
  await eventually(async () => {
    const response = await fetch(new URL(`/${kind}`, publicationProbe), { signal: AbortSignal.timeout(1500) });
    if (!response.ok) throw new Error(`Relay publication probe returned ${response.status}`);
    return response.text();
  }, result => result === 'published', `installed ${kind} Relay publication`);
}

async function readRelayAckCount(senderProfileId) {
  if (managed) return null;
  const url = new URL('/ack-count', publicationProbe);
  url.searchParams.set('sender', senderProfileId);
  const response = await fetch(url, { signal: AbortSignal.timeout(1500) });
  if (!response.ok) throw new Error(`Relay acknowledgement probe returned ${response.status}`);
  const count = Number(await response.text());
  if (!Number.isSafeInteger(count) || count < 0) throw new Error('Invalid Relay acknowledgement count');
  return count;
}

async function readOriginalFetchCount() {
  if (managed) return null;
  const response = await fetch(new URL('/original-count', publicationProbe), { signal: AbortSignal.timeout(1500) });
  if (!response.ok) throw new Error(`Relay original-fetch probe returned ${response.status}`);
  const count = Number(await response.text());
  if (!Number.isSafeInteger(count) || count < 0) throw new Error('Invalid Relay original-fetch count');
  return count;
}

async function readRelayPreviewCount(deviceId) {
  if (managed) return null;
  const url = new URL('/preview-count', publicationProbe);
  url.searchParams.set('device', deviceId);
  const response = await fetch(url, { signal: AbortSignal.timeout(1500) });
  if (!response.ok) throw new Error(`Relay preview publication probe returned ${response.status}`);
  const count = Number(await response.text());
  if (!Number.isSafeInteger(count) || count < 0) throw new Error('Invalid Relay preview publication count');
  return count;
}

function approveModal(pid) {
  const command = `
$ErrorActionPreference = 'Stop'
Add-Type @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class PawInstalledDialog {
  delegate bool EnumWindow(IntPtr window, IntPtr state);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindow callback, IntPtr state);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder name, int capacity);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr window, StringBuilder name, int capacity);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
  [DllImport("user32.dll")] static extern bool IsWindow(IntPtr window);
  [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);
  public static string Title(IntPtr window) {
    var title = new StringBuilder(256);
    GetWindowText(window, title, title.Capacity);
    return title.ToString();
  }
  public static bool StillVisible(IntPtr window) { return IsWindow(window) && IsWindowVisible(window); }
  public static void ClickSecondCustomButton(IntPtr window) {
    // Electron 45.2.1 uses TaskDialogIndirect with custom IDs 100 and 101.
    // The exact two controls and title are checked by the caller first.
    SendMessage(window, 0x466, new IntPtr(101), IntPtr.Zero);
  }
  public static IntPtr Find(int target) {
    IntPtr result = IntPtr.Zero;
    EnumWindows((window, state) => {
      uint process;
      GetWindowThreadProcessId(window, out process);
      var name = new StringBuilder(32);
      GetClassName(window, name, name.Capacity);
      if (process == (uint)target && name.ToString() == "#32770" && IsWindowVisible(window)) {
        result = window; return false;
      }
      return true;
    }, IntPtr.Zero);
    return result;
  }
}
'@
$deadline = [DateTime]::UtcNow.AddSeconds(15)
do {
  $dialog = [PawInstalledDialog]::Find(${pid})
  if ($dialog -ne [IntPtr]::Zero) { break }
  Start-Sleep -Milliseconds 100
} while ([DateTime]::UtcNow -lt $deadline)
if ($dialog -eq [IntPtr]::Zero) { throw 'Installed confirmation dialog not found' }
# Electron's TaskDialogIndirect exposes its custom buttons as DirectUI panes,
# with no InvokePattern. Identify the exact two controls before sending its
# documented TDM_CLICK_BUTTON message to the second custom button. The app
# still validates the protected operation before and after confirmation.
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$root = [System.Windows.Automation.AutomationElement]::FromHandle($dialog)
$found = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants,
  [System.Windows.Automation.Condition]::TrueCondition)
$buttons = @()
for ($i = 0; $i -lt $found.Count; $i++) {
  $button = $found[$i]
  if ($button.Current.ClassName -eq 'CCPushButton' -and
      $button.Current.ControlType -eq [System.Windows.Automation.ControlType]::Pane -and
      $button.Current.IsEnabled) { $buttons += $button }
}
$cancel = @($buttons | Where-Object { $_.Current.Name -in @('Отмена', 'Cancel') })
$approve = @($buttons | Where-Object { $_.Current.Name -notin @('Отмена', 'Cancel') })
if ($buttons.Count -ne 2 -or $cancel.Count -ne 1 -or $approve.Count -ne 1 -or
    [string]::IsNullOrWhiteSpace($approve[0].Current.Name) -or
    [PawInstalledDialog]::Title($dialog) -cne $approve[0].Current.Name) {
  throw ('Installed confirmation controls ambiguous: ' + (($buttons | ForEach-Object { $_.Current.Name }) -join ', '))
}
[PawInstalledDialog]::ClickSecondCustomButton($dialog)
$deadline = [DateTime]::UtcNow.AddSeconds(3)
do {
  if (-not [PawInstalledDialog]::StillVisible($dialog)) { exit 0 }
  Start-Sleep -Milliseconds 100
} while ([DateTime]::UtcNow -lt $deadline)
throw ('Installed confirmation dialog remained open after native button click: ' +
  [PawInstalledDialog]::Title($dialog))
`;
  const result = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command],
    { windowsHide: true, encoding: 'utf8', timeout: 20_000 });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, `Installed confirmation failed: ${result.stderr}`);
}

function dismissOutcomeNotice(pid, message) {
  if (!message) return;
  const command = `
$ErrorActionPreference = 'Stop'
Add-Type @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class PawInstalledNotice {
  delegate bool EnumWindow(IntPtr window, IntPtr state);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindow callback, IntPtr state);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder name, int capacity);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr window, StringBuilder name, int capacity);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
  [DllImport("user32.dll")] static extern bool IsWindow(IntPtr window);
  [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);
  public static string Title(IntPtr window) {
    var title = new StringBuilder(256);
    GetWindowText(window, title, title.Capacity);
    return title.ToString();
  }
  public static bool StillVisible(IntPtr window) { return IsWindow(window) && IsWindowVisible(window); }
  public static void Dismiss(IntPtr window) { SendMessage(window, 0x466, new IntPtr(1), IntPtr.Zero); }
  public static IntPtr Find(int target) {
    IntPtr result = IntPtr.Zero;
    EnumWindows((window, state) => {
      uint process;
      GetWindowThreadProcessId(window, out process);
      var name = new StringBuilder(32);
      GetClassName(window, name, name.Capacity);
      if (process == (uint)target && name.ToString() == "#32770" && IsWindowVisible(window)) {
        result = window; return false;
      }
      return true;
    }, IntPtr.Zero);
    return result;
  }
}
'@
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$expected = @(${JSON.stringify(message.ru)}, ${JSON.stringify(message.en)})
$deadline = [DateTime]::UtcNow.AddSeconds(2)
do {
  $notice = [PawInstalledNotice]::Find(${pid})
  if ($notice -ne [IntPtr]::Zero) { break }
  Start-Sleep -Milliseconds 100
} while ([DateTime]::UtcNow -lt $deadline)
if ($notice -eq [IntPtr]::Zero) { exit 0 }
$root = [System.Windows.Automation.AutomationElement]::FromHandle($notice)
$found = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants,
  [System.Windows.Automation.Condition]::TrueCondition)
$names = @()
$buttons = @()
for ($i = 0; $i -lt $found.Count; $i++) {
  $item = $found[$i]
  if (-not [string]::IsNullOrWhiteSpace($item.Current.Name)) { $names += $item.Current.Name }
  if ($item.Current.ClassName -eq 'CCPushButton' -and
      $item.Current.ControlType -eq [System.Windows.Automation.ControlType]::Pane) { $buttons += $item }
}
if ($buttons.Count -ne 1 -or $buttons[0].Current.Name -notin @('OK', 'ОК') -or
    -not ($names | Where-Object { $_ -cin $expected })) {
  throw ('Unexpected installed notice: ' + [PawInstalledNotice]::Title($notice) +
    '; controls: ' + ($names -join ', '))
}
[PawInstalledNotice]::Dismiss($notice)
$deadline = [DateTime]::UtcNow.AddSeconds(3)
do {
  if (-not [PawInstalledNotice]::StillVisible($notice)) { exit 0 }
  Start-Sleep -Milliseconds 100
} while ([DateTime]::UtcNow -lt $deadline)
throw 'Installed success notice remained open after native OK click'
`;
  const result = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command],
    { windowsHide: true, encoding: 'utf8', timeout: 10_000 });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, `Installed success notice failed: ${result.stderr}`);
}

const outcomeNotices = {
  friendsRelayInvitationApply: {
    admitted: { ru: 'Допуск к Relay получен.', en: 'Relay access granted.' },
    'roster-pending': { ru: 'Допуск к Relay получен. Актуальность реестра устройств пока не подтверждена.',
      en: 'Relay access granted. The current device roster still needs confirmation.' },
  },
  applyFriendsRelayChoice: { selected: { ru: 'Выбор Relay сохранён.', en: 'Relay choice saved.' } },
  queueFriendsFirstContact: { queued: { ru: 'Запрос в друзья добавлен в очередь.', en: 'Friend request queued.' } },
};

class InstalledClient {
  constructor(profile) { this.profile = profile; this.id = 0; this.pending = new Map(); this.stderr = ''; this.phase = 'startup'; }
  async start() {
    this.port = undefined;
    this.mainEndpoint = undefined;
    this.stderr = '';
    this.phase = 'startup';
    const env = friendsStockProbeEnv(process.env);
    delete env.ELECTRON_RUN_AS_NODE;
    delete env.PAWTALK_DEV_URL;
    this.child = spawn(path.join(input.installed, 'PawTalk.exe'), [
      '--smoke', '--friends-stock-qa-visible', '--inspect=127.0.0.1:0',
      '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0',
      `--user-data-dir=${this.profile}`,
    ], { cwd: input.installed, env, stdio: ['ignore', 'ignore', 'pipe'] });
    assert.ok(Number.isInteger(this.child.pid) && this.child.pid > 0, 'Installed Client Main PID is unavailable');
    this.mainPid = this.child.pid;
    this.child.stderr.on('data', bytes => {
      this.stderr = (this.stderr + bytes.toString()).slice(-16384);
      const match = this.stderr.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\/devtools\/browser\//u);
      if (match) this.port = Number(match[1]);
    });
    const target = await eventually(async () => {
      if (this.child.exitCode !== null) throw new Error(`installed Client exited: ${this.stderr}`);
      if (!this.port) return null;
      const response = await fetch(`http://127.0.0.1:${this.port}/json/list`, { signal: AbortSignal.timeout(1500) });
      return (await response.json()).find(item => item.type === 'page' && item.url.startsWith('file:'));
    }, Boolean, 'installed Client page');
    this.socket = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      this.socket.addEventListener('open', resolve, { once: true });
      this.socket.addEventListener('error', reject, { once: true });
    });
    this.socket.addEventListener('message', event => {
      const reply = JSON.parse(event.data), task = this.pending.get(reply.id);
      if (!task) return;
      this.pending.delete(reply.id);
      clearTimeout(task.timer);
      if (reply.error) task.reject(new Error(JSON.stringify(reply.error)));
      else task.resolve(reply.result);
    });
    this.mainEndpoint = await eventually(() =>
      Promise.resolve(this.stderr.match(/Debugger listening on (ws:\/\/127\.0\.0\.1:\d+\/[a-f0-9-]+)/u)?.[1]),
    Boolean, 'installed Main inspector');
    this.phase = 'friends-preload';
    await eventually(() => this.evaluate('typeof window.desktop?.getFriendsIdentity === "function"'), Boolean, 'Friends preload');
    this.phase = 'friends-access';
    await eventually(() => this.evaluate('window.desktop.getFriendsSystemAccess()'), value => value === 'available', 'Friends access');
    this.phase = 'friends-identity';
    this.identity = await this.evaluate('window.desktop.getFriendsIdentity()');
    assert.match(this.identity?.profileId ?? '', /^[a-f0-9]{64}$/u);
  }
  rpc(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = ++this.id;
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`${method} timed out during ${this.phase}`)); }, 30_000);
      this.pending.set(id, { resolve, reject, timer });
      this.socket.send(JSON.stringify({ id, method, params }));
    });
  }
  async evaluate(expression) {
    const result = await this.rpc('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
    return result.result.value;
  }
  async mainEvaluate(expression) {
    const socket = new WebSocket(this.mainEndpoint);
    await new Promise((resolve, reject) => {
      socket.addEventListener('open', resolve, { once: true });
      socket.addEventListener('error', reject, { once: true });
    });
    try {
      const reply = await new Promise((resolve, reject) => {
        let settled = false;
        const fail = reason => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          reject(new Error(`Installed Main inspector ${reason} during ${this.phase}; ` +
            `client exited=${this.child?.exitCode !== null}; signal=${this.child?.signalCode ?? 'none'}`));
        };
        const timer = setTimeout(() => fail('timed out'), 20_000);
        socket.addEventListener('error', () => fail('socket error'), { once: true });
        socket.addEventListener('close', () => fail('socket closed'), { once: true });
        socket.addEventListener('message', event => {
          const value = JSON.parse(event.data);
          if (value.id !== 1) return;
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (value.error || value.result?.exceptionDetails) reject(new Error(JSON.stringify(value.error ?? value.result.exceptionDetails)));
          else resolve(value.result.result.value);
        });
        socket.send(JSON.stringify({ id: 1, method: 'Runtime.evaluate',
          params: { expression, awaitPromise: true, returnByValue: true } }));
      });
      return reply;
    } finally { socket.close(); }
  }
  async focus(operation = 'unknown') {
    this.phase = `foreground:${operation}`;
    // Repeated read-only polling must not restore the already active window:
    // restore/show can revoke and restart protected workers on every sample.
    let stable = 0;
    for (let attempt = 0; attempt < 3; attempt++) {
      const current = await this.evaluate('(async () => ({ nativeActive: await window.desktop.windowActive(), ' +
        'documentFocused: document.visibilityState === "visible" && document.hasFocus() }))()').catch(() => null);
      if (current?.nativeActive !== true || current.documentFocused !== true) break;
      stable++;
      if (attempt < 2) await new Promise(resolve => setTimeout(resolve, 100));
    }
    if (stable === 3) return;
    // Both installed profiles stay running for delivery. Only the target may
    // own the native foreground while Main authorizes a protected operation.
    for (const other of clients) {
      if (other === this || !other.mainEndpoint || other.child?.exitCode !== null ||
          other.child?.signalCode !== null) continue;
      await other.mainEvaluate(`(()=>{const window=process.mainModule.require('electron').BrowserWindow.getAllWindows()[0];
        window.minimize();return true})()`);
      // Another live Client can restore its window before the observation.
      // Only the target's native foreground, checked below, authorizes the call.
    }
    const installedWindow = await this.mainEvaluate(`(()=>{const window=process.mainModule.require('electron').BrowserWindow.getAllWindows()[0];
      window.restore();window.show();window.focus();return {pid:process.pid,visible:window.isVisible(),
        minimized:window.isMinimized(),handle:window.getNativeWindowHandle().readBigUInt64LE(0).toString()}})()`);
    assert.equal(installedWindow.visible, true, 'Installed Client window remained hidden');
    assert.equal(installedWindow.minimized, false, 'Installed Client window remained minimized');
    assert.ok(Number.isInteger(installedWindow.pid) && installedWindow.pid > 0);
    assert.equal(installedWindow.pid, this.mainPid, 'Installed Client Main PID changed');
    assert.match(installedWindow.handle, /^[1-9][0-9]*$/u);
    try { await requireInstalledMainForeground({
      bringToFront: () => this.rpc('Page.bringToFront'),
      focusDocument: () => this.evaluate('window.focus()'),
      documentFocused: () => this.evaluate('document.visibilityState === "visible" && document.hasFocus()'),
      windowActive: () => this.evaluate('window.desktop.windowActive()'),
      activateWindow: async () => {
        const command = `
          Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class PawInstalledForeground {
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr window);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
}
'@
          $target = [IntPtr]::new([Int64]::Parse('${installedWindow.handle}'));
          $shell = New-Object -ComObject WScript.Shell;
          $deadline = [DateTime]::UtcNow.AddSeconds(3);
          do {
            [void]$shell.AppActivate(${installedWindow.pid});
            [void][PawInstalledForeground]::SetForegroundWindow($target);
            if ([PawInstalledForeground]::GetForegroundWindow() -eq $target) { exit 0 }
            Start-Sleep -Milliseconds 100
          } while ([DateTime]::UtcNow -lt $deadline)
          $foreground = [PawInstalledForeground]::GetForegroundWindow();
          [uint32]$foregroundPid = 0;
          [void][PawInstalledForeground]::GetWindowThreadProcessId($foreground, [ref]$foregroundPid);
          Write-Error "Target handle ${installedWindow.handle} did not gain foreground; current process $foregroundPid";
          exit 1`;
        const result = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command],
          { windowsHide: true, encoding: 'utf8', timeout: 10_000 });
        if (result.error) throw result.error;
        assert.equal(result.status, 0, `Could not activate installed Client: ${result.stderr}`);
        // Reassert focus from the installed Main after the short-lived PowerShell
        // helper exits. The protected call still requires stable native focus.
        await this.mainEvaluate(`(()=>{const window=process.mainModule.require('electron').BrowserWindow.getAllWindows()[0];
          window.focus();return window.isFocused()})()`);
      },
    }); } catch (error) {
      const state = await this.evaluate('(async () => ({ nativeActive: await window.desktop.windowActive(), ' +
        'documentVisible: document.visibilityState, documentFocused: document.hasFocus() }))()').catch(() => null);
      throw new Error(`${error.message}: ${JSON.stringify({ state, mainPid: this.mainPid, stderr: this.stderr })}`);
    }
  }
  async call(name, ...args) {
    await this.focus(name);
    this.phase = `call:${name}`;
    return this.evaluate(`window.desktop[${JSON.stringify(name)}](...${JSON.stringify(args)})`);
  }
  async callWithConfirmation(name, ...args) {
    await this.focus(name);
    this.phase = `confirmation-start:${name}`;
    await this.evaluate(`window.__stockRelayConfirmation = window.desktop[${JSON.stringify(name)}](...${JSON.stringify(args)}); true`);
    approveModal(this.mainPid);
    this.phase = `confirmation-result:${name}`;
    const outcome = await this.evaluate('window.__stockRelayConfirmation');
    dismissOutcomeNotice(this.mainPid, outcomeNotices[name]?.[outcome?.status]);
    return outcome;
  }
  async close() {
    this.socket?.close();
    if (this.child && this.child.exitCode === null && this.child.signalCode === null) {
      const result = spawnSync('taskkill.exe', ['/PID', String(this.child.pid), '/T', '/F'],
        { windowsHide: true, encoding: 'utf8', timeout: 10_000 });
      if (result.error) throw result.error;
      await new Promise(resolve => {
        if (this.child.exitCode !== null || this.child.signalCode !== null) return resolve();
        const timer = setTimeout(() => { this.child.kill(); resolve(); }, 10_000);
        this.child.once('exit', () => { clearTimeout(timer); resolve(); });
      });
      assert.ok(this.child.exitCode !== null || this.child.signalCode !== null,
        `Installed Client did not exit before profile reopen: ${result.stderr}`);
    }
  }
}

async function issueAdmission(profileId) {
  if (managed) {
    const matches = input.invitations.filter(text => decodeRelayInvitation(text)?.profileId === profileId);
    assert.equal(matches.length, 1, 'Managed Relay must issue one exact-profile invitation');
    const carrier = decodeRelayInvitation(matches[0]);
    assert.equal(carrier.relayId, input.relayId);
    assert.equal(carrier.generationId, input.generationId);
    assert.equal(carrier.origin, input.origin);
    assert.equal(carrier.tlsFingerprint, input.fingerprint);
    return matches[0];
  }
  copiedInvite = undefined;
  const current = await operatorCall('invites.list');
  const review = await operatorCall('invites.preview', { pageId: current.pageId, kind: 'create', profileId,
    expiresAtMs: Date.now() + 5 * 60_000, grantExpiresAtMs: Date.now() + 30 * 60_000 });
  assert.equal((await operatorCall('invites.commit', { previewId: review.previewId })).kind, 'create');
  const carrier = decodeRelayInvitation(copiedInvite);
  assert.equal(carrier?.profileId, profileId);
  assert.equal(carrier?.origin, input.origin);
  assert.equal(carrier?.tlsFingerprint, input.fingerprint);
  return copiedInvite;
}

const clients = input.profiles.map(profile => new InstalledClient(profile));
try {
  await clients[0].start();
  await clients[1].start();
  assert.notEqual(clients[0].identity.profileId, clients[1].identity.profileId);
  // The unpublished v5 QA profile must expose the exact B38 lane in both
  // installed Main processes. Without a trusted Host bundle, neither process
  // may create consent or display a Community card. Positive disclosure needs
  // two real Community memberships and a retained independent Host head.
  for (const [index, client] of clients.entries()) {
    const peerId = clients[1 - index].identity.profileId;
    assert.deepEqual(await client.call('readFriendsCommonCommunityAvailability'), { status: 'ready' },
      'Installed B38 QA capability was not registered from the build profile');
    assert.deepEqual(await client.call('activateFriendsCommonCommunity', peerId, '{}'),
      { status: 'unavailable' }, 'Malformed Host bundle opened installed Community disclosure');
    assert.deepEqual(await client.call('readFriendsCommonCommunityCard', peerId, '{}'),
      { status: 'unavailable' }, 'Installed Community card appeared without a Host proof');
  }
  if (managed) {
    for (const [index, client] of clients.entries()) {
      const joined = await client.evaluate(`window.desktop.membership('join', ${JSON.stringify({
        address: input.communityInvitations[index], nickname: `B38 QA ${index + 1}`,
        deviceLabel: `B38 QA Windows ${index + 1}` })})`);
      verifyInstalledCommunityJoin(joined, input.communityServerId);
      writeFileSync(path.join(input.barrierDir, `community-joined-${index + 1}`), 'joined', { flag: 'wx' });
      await eventually(() => existsSync(path.join(input.barrierDir, `continue-community-${index + 1}`)),
        Boolean, `managed Relay reopen after Community join ${index + 1}`, 270_000);
    }
  }
  for (const [index, client] of clients.entries()) {
    const invitation = await issueAdmission(client.identity.profileId);
    const preview = await client.call('friendsRelayInvitationPreview', invitation);
    assert.equal(preview.status, 'ready', `installed invitation preview: ${JSON.stringify(preview)}`);
    const traceStart = client.stderr.length;
    let applied = await client.callWithConfirmation('friendsRelayInvitationApply', preview.token);
    if (managed && applied.status === 'unavailable' &&
        client.stderr.slice(traceStart).includes('FRIENDS_STOCK_QA_ADMISSION http-503 STATE')) {
      // A complete 503 from this pinned invitation endpoint is a definite
      // pre-commit rejection. The Manager verifies the disposable invitation
      // ledger before permitting one fresh preview and explicit confirmation.
      writeFileSync(path.join(input.barrierDir, `admission-rejected-${index + 1}`), 'http-503', { flag: 'wx' });
      await eventually(() => existsSync(path.join(input.barrierDir, `continue-rejected-${index + 1}`)), Boolean,
        `managed Relay reopen after definite admission rejection ${index + 1}`, 270_000);
      const retry = await client.call('friendsRelayInvitationPreview', invitation);
      assert.equal(retry.status, 'ready', `installed invitation retry preview: ${JSON.stringify(retry)}`);
      applied = await client.callWithConfirmation('friendsRelayInvitationApply', retry.token);
    }
    const admissionTrace = client.stderr.split(/\r?\n/u)
      .filter(line => line.includes('FRIENDS_STOCK_QA_ADMISSION')).slice(-8).map(line => line.slice(-160));
    assert.ok(applied.status === 'admitted' || managed && applied.status === 'roster-pending',
      `installed invitation apply: ${JSON.stringify(applied)}; stages=${JSON.stringify(admissionTrace)}`);
    if (managed) {
      // The grant is durable even when roster publication cannot cross the
      // immediate Host transition. Confirm the next C before retrying only
      // the exact signed roster, never the invitation redemption.
      writeFileSync(path.join(input.barrierDir, `grant-committed-${index + 1}`), applied.status, { flag: 'wx' });
      await eventually(() => existsSync(path.join(input.barrierDir, `continue-${index + 1}`)), Boolean,
        `managed Relay reopen after admission ${index + 1}`, 270_000);
      if (applied.status === 'roster-pending') {
        const roster = await client.call('listFriendsOwnDevices', client.identity.profileId);
        assert.equal(roster.status, 'ready', `installed roster after durable admission: ${JSON.stringify(roster)}`);
        const publication = await client.call('publishFriendsOwnRoster', client.identity.profileId, roster.rosterHead);
        assert.ok(publication.status === 'checked' && publication.accepted > 0 && publication.pending === 0 &&
          publication.quarantined === 0,
        `installed roster publication after managed reopen: ${JSON.stringify(publication)}`);
        writeFileSync(path.join(input.barrierDir, `roster-committed-${index + 1}`), 'checked', { flag: 'wx' });
        await eventually(() => existsSync(path.join(input.barrierDir, `continue-roster-${index + 1}`)), Boolean,
          `managed Relay reopen after roster ${index + 1}`, 120_000);
      }
    }
  }
  const receiver = clients[1], sender = clients[0];
  const routes = await receiver.call('listFriendsOwnInviteRoutes', receiver.identity.profileId, null);
  assert.equal(routes.status, 'ready', `own invite routes: ${JSON.stringify(routes)}`);
  const selected = routes.routes.find(item => item.route?.relayId === input.relayId);
  assert.ok(selected, `new Relay route absent from installed own invites: ${JSON.stringify(routes)}`);
  const listed = await receiver.call('listFriendsOwnInvites', selected.token, null);
  assert.equal(listed.status, 'ready');
  let ownInvite = await receiver.call('issueFriendsOwnInvite', selected.token);
  // A managed Host may close the prior OPEN after an independent authority
  // advance. This observation is before the code-issue request is handed off:
  // no remote outcome needs guessing, and the protected local reservation was
  // removed by the ordinary Client. Let the Host prove a newer OPEN first.
  if (managed && ownInvite.status === 'unavailable' &&
      receiver.stderr.match(/FRIENDS_STOCK_QA_OWN_INVITE[^\r\n]*/gu)?.at(-1) ===
        'FRIENDS_STOCK_QA_OWN_INVITE mailbox-open DM_RELAY_MAILBOX_PROTOCOL') {
    writeFileSync(path.join(input.barrierDir, 'friend-code-prehandoff-rejected'), 'mailbox-open', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-friend-code-prehandoff')), Boolean,
      'managed Relay reopen before friend code retry', 270_000);
    const refreshed = await receiver.call('listFriendsOwnInvites', selected.token, null);
    assert.equal(refreshed.status, 'ready', 'own invite list after pre-handoff rejection');
    ownInvite = await receiver.call('issueFriendsOwnInvite', selected.token);
  }
  assert.equal(ownInvite.status, 'issued', `own invite issue: ${JSON.stringify(ownInvite)}; ` +
    `QA phase: ${receiver.stderr.match(/FRIENDS_STOCK_QA_OWN_INVITE[^\r\n]*/gu)?.at(-1) ?? 'not recorded'}`);
  assert.ok(ownInvite.cardText && ownInvite.friendCode);
  if (managed) assert.ok(ownInvite.expiresAtMs - Date.now() >= 5 * 60_000,
    'Installed Friends card must remain valid across bounded Host transitions');
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'friend-code-committed'), 'issued', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-friend-code')), Boolean,
      'managed Relay reopen after friend code', 120_000);
    // Keep the recipient in the foreground while its normal first-contact
    // receiver publishes a usable prekey pair. The Manager checks the actual
    // Relay ledger before releasing the sender's first-contact path.
    const resumed = await receiver.call('resumeFriendsConversation');
    assert.ok(!['locked', 'unavailable'].includes(resumed.status));
    writeFileSync(path.join(input.barrierDir, 'recipient-prekeys-started'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-recipient-prekeys')), Boolean,
      'managed Relay recipient prekey readiness', 270_000);
  }
  const choices = await sender.call('previewFriendsRelayChoices', ownInvite.cardText);
  assert.equal(choices.status, 'ready', `first-contact Relay choices: ${JSON.stringify(choices)}`);
  const choice = choices.choices.find(item => item.route?.relayId === input.relayId);
  assert.ok(choice, `installed Client did not offer the admitted Relay: ${JSON.stringify(choices)}`);
  const selectedRoute = await sender.callWithConfirmation('applyFriendsRelayChoice', choice.token);
  assert.equal(selectedRoute.status, 'selected', `first-contact Relay selection: ${JSON.stringify(selectedRoute)}`);
  const request = await sender.call('previewFriendsFirstContact', ownInvite.cardText, ownInvite.friendCode);
  assert.equal(request.status, 'ready', `first contact preview: ${JSON.stringify(request)}`);
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'request-previewed'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-request-preview')), Boolean,
      'managed Relay open before first-contact submission', 270_000);
  }
  let queued = await sender.callWithConfirmation('queueFriendsFirstContact', request.token);
  // A managed Relay can drain between the read-only OPEN check and the first
  // transport handoff. This exact local refusal has neither a remote attempt
  // nor a saved outbox row. Model a fresh explicit user retry after Manager
  // has proved the current OPEN; never retry an ambiguous handoff.
  if (managed && queued.status === 'unavailable' &&
      sender.stderr.match(/FRIENDS_STOCK_QA_FIRST_CONTACT[^\r\n]*/gu)?.at(-1) ===
        'FRIENDS_STOCK_QA_FIRST_CONTACT target-admission/local unavailable') {
    const beforeRetry = await sender.call('listFriendsRequests', null);
    assert.equal(beforeRetry.status, 'ready');
    assert.deepEqual(beforeRetry.rows, [], 'local first-contact refusal retained an outgoing request');
    writeFileSync(path.join(input.barrierDir, 'request-local-unavailable'), 'pre-handoff', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-request-local-unavailable')), Boolean,
      'managed Relay reopen before explicit first-contact retry', 270_000);
    const renewed = await sender.call('previewFriendsFirstContact', ownInvite.cardText, ownInvite.friendCode);
    assert.equal(renewed.status, 'ready', `first-contact retry preview: ${JSON.stringify(renewed)}`);
    queued = await sender.callWithConfirmation('queueFriendsFirstContact', renewed.token);
  }
  if (queued.status !== 'queued') {
    const outgoing = await sender.call('listFriendsRequests', null).catch(error => ({ error: error.message }));
    throw new Error(`first contact queue: ${JSON.stringify(queued)}; outgoing: ${JSON.stringify(outgoing)}; ` +
      `QA phase: ${sender.stderr.match(/FRIENDS_STOCK_QA_FIRST_CONTACT[^\r\n]*/gu)?.at(-1) ?? 'not recorded'}`);
  }
  assert.ok(!['locked', 'unavailable'].includes((await sender.call('resumeFriendsConversation')).status));
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'request-queued'), 'queued', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-request-publication')), Boolean,
      'managed Relay request publication after Host reopen', 330_000);
  } else await waitForRelayPublication('request');
  let incoming;
  try {
    incoming = await eventually(() => receiver.call('listFriendsRequests', null), page =>
      page?.status === 'ready' && page.rows?.some(row => row.peerId === sender.identity.profileId && row.direction === 'incoming'),
    'installed incoming friend request', 90_000);
  } catch (error) {
    const resumed = await receiver.call('resumeFriendsConversation').catch(failure => ({ error: failure.message }));
    throw new Error(`${error.message}; ${JSON.stringify({ resumed, receiverPhase: receiver.phase,
      receiverAlive: receiver.child?.exitCode === null && receiver.child?.signalCode === null,
      inboxStages: receiver.stderr.match(/FRIENDS_STOCK_QA_REQUEST_INBOX [a-z0-9-]+ [A-Za-z0-9_-]+/gu)?.slice(-16) ?? [] })}`);
  }
  const row = incoming.rows.find(item => item.peerId === sender.identity.profileId && item.direction === 'incoming');
  assert.match(row.actionToken ?? '', /^[a-f0-9]{32}$/u);
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'request-received'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-request-received')), Boolean,
      'managed Relay reopen before friendship acceptance', 270_000);
  }
  let accepted = await receiver.call('resolveFriendsRequest', sender.identity.profileId, row.actionToken, 'accept');
  if (managed && accepted.status === 'unavailable') {
    // The local pair transition and encrypted resolution outbox share one
    // transaction. A still-pending row proves this attempt did not stage a
    // resolution. Wait for a new Host OPEN before one fresh user action.
    const pending = await receiver.call('listFriendsRequests', null);
    const unchanged = pending.status === 'ready' && pending.rows.filter(item =>
      item.peerId === sender.identity.profileId && item.direction === 'incoming');
    assert.equal(unchanged?.length, 1, 'Uncertain friendship acceptance must not be retried');
    writeFileSync(path.join(input.barrierDir, 'resolution-local-unavailable'), 'pre-stage', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-resolution-local-unavailable')), Boolean,
      'managed Relay reopen before explicit friendship acceptance retry', 270_000);
    const refreshed = await receiver.call('listFriendsRequests', null);
    const exact = refreshed.status === 'ready' && refreshed.rows.filter(item =>
      item.peerId === sender.identity.profileId && item.direction === 'incoming');
    assert.equal(exact?.length, 1, 'Friendship acceptance changed during Host transition');
    accepted = await receiver.call('resolveFriendsRequest', sender.identity.profileId, exact[0].actionToken, 'accept');
  }
  assert.equal(accepted.status, 'queued', `friendship acceptance: ${JSON.stringify(accepted)}`);
  assert.ok(!['locked', 'unavailable'].includes((await receiver.call('resumeFriendsConversation')).status));
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'resolution-queued'), 'queued', { flag: 'wx' });
    try {
      await eventually(async () => {
        if (existsSync(path.join(input.barrierDir, 'continue-resolution-publication'))) return true;
        // The exact accepted event is already protected in the outbox. Keep
        // its publisher eligible while Host advances F/C, without repeating
        // the user's acceptance or creating another resolution packet.
        await receiver.focus('publish accepted friendship');
        await receiver.call('resumeFriendsConversation');
        await new Promise(resolve => setTimeout(resolve, 35_000));
        return existsSync(path.join(input.barrierDir, 'continue-resolution-publication'));
      }, Boolean, 'managed Relay resolution publication after Host reopen', 330_000);
    } catch (error) {
      const current = await receiver.call('openFriendsConversation', sender.identity.profileId).catch(() => null);
      const diagnostics = current?.draftToken
        ? await receiver.call('readFriendsRelayDiagnostics', sender.identity.profileId, current.draftToken)
          .catch(diagnosticError => ({ status: 'unavailable', reason: diagnosticError.message })) : null;
      const resolutionStatus = path.join(receiver.profile, 'friends-resolution-status.qa');
      const savedStages = existsSync(resolutionStatus) ? readFileSync(resolutionStatus, 'ascii').slice(0, 4096).trim().split('\n') : [];
      const resolutionStages = savedStages.length <= 24 && savedStages.every(row =>
        /^[0-9]{13} [a-z0-9-]{1,32} [A-Za-z0-9_-]{1,64}$/u.test(row)) ? savedStages : ['invalid-qa-status'];
      throw new Error(`${error.message}; receiver diagnostics: ${JSON.stringify(diagnostics)}; ` +
        `resolution worker: ${JSON.stringify(resolutionStages)}`, { cause: error });
    }
  } else await waitForRelayPublication('resolution');
  // The receiving Client last held foreground during acceptance. Explicitly
  // resume the sender after Host confirms the new OPEN so its protected
  // response receiver can fetch the already-published resolution.
  assert.ok(!['locked', 'unavailable'].includes((await sender.call('resumeFriendsConversation')).status));
  try {
    await eventually(() => sender.call('getFriendsRelationship', receiver.identity.profileId),
      item => item?.status === 'ready' && item.relationship === 'friends',
      'sender accepted friendship', 90_000);
  } catch (error) {
    const [outgoing, receiverRelation] = await Promise.all([
      sender.call('listFriendsRequests', null).catch(() => null),
      receiver.call('getFriendsRelationship', sender.identity.profileId).catch(() => null),
    ]);
    throw new Error(`${error.message}; ${JSON.stringify({
      outgoingStatus: outgoing?.status ?? null,
      outgoingStates: outgoing?.rows?.map(row => ({ direction: row.direction, status: row.status })) ?? null,
      receiverRelation: receiverRelation?.relationship ?? receiverRelation?.status ?? null,
      senderPhase: sender.phase, receiverPhase: receiver.phase,
      resolutionStages: sender.stderr.match(/FRIENDS_STOCK_QA_RESOLUTION [a-z0-9-]+ [A-Za-z0-9_-]+/gu)?.slice(-24) ?? [],
    })}`);
  }
  const open = await eventually(() => sender.call('openFriendsConversation', receiver.identity.profileId),
    page => page?.status === 'ready' && Boolean(page.sendToken) && Boolean(page.deliveryToken),
  'sendable installed conversation', 60_000);
  const acknowledgedBeforeText = managed ? null : await readRelayAckCount(sender.identity.profileId);
  const message = 'Stock installed Relay E2E ' + Date.now().toString(36);
  let sent = await sender.call('sendFriendsConversation', receiver.identity.profileId, message, open.sendToken);
  if (sent.status === 'invalid-request') {
    // A foreground UI refresh can replace the one-use send token between
    // separate installed IPC calls. This refusal occurs before staging any
    // ciphertext or outbox intent. Refresh the scope and make one explicit
    // attempt while the same installed window holds focus.
    await sender.focus('refresh installed send scope');
    sent = await sender.evaluate(`(async () => {
      const peerId = ${JSON.stringify(receiver.identity.profileId)};
      const page = await window.desktop.openFriendsConversation(peerId);
      if (page?.status !== 'ready' || !page.sendToken) return { status: 'unavailable' };
      return window.desktop.sendFriendsConversation(peerId, ${JSON.stringify(message)}, page.sendToken);
    })()`);
  }
  assert.ok(['queued', 'recovered'].includes(sent.status), `installed send: ${JSON.stringify(sent)}`);
  let deliveryToken = open.deliveryToken;
  async function readCurrentDeliveryStatus() {
    let reply = await sender.call('readFriendsDeliveryStatuses', receiver.identity.profileId, deliveryToken, [sent.messageId]);
    if (reply?.status !== 'invalid-request') return reply;
    // Bringing the other installed window forward can make the renderer
    // resume its conversation and replace this short-lived read token.
    const current = await sender.call('openFriendsConversation', receiver.identity.profileId);
    assert.equal(current.status, 'ready', `reopen installed delivery scope: ${JSON.stringify(current)}`);
    assert.ok(current.deliveryToken, 'reopened installed conversation has no delivery token');
    deliveryToken = current.deliveryToken;
    reply = await sender.call('readFriendsDeliveryStatuses', receiver.identity.profileId, deliveryToken, [sent.messageId]);
    return reply;
  }
  if (!managed) {
    // Exercise one foreground handoff before Relay acceptance. Let the
    // recipient finish any consent work, then restore the sender's protected
    // publisher. Repeatedly switching windows during one HTTPS handoff would
    // revoke its lease and test focus churn instead of message delivery.
    const receiverResumed = await receiver.call('resumeFriendsConversation');
    assert.ok(!['locked', 'unavailable'].includes(receiverResumed.status));
    await new Promise(resolve => setTimeout(resolve, 35_000));
    const senderResumed = await sender.call('resumeFriendsConversation');
    assert.ok(!['locked', 'unavailable'].includes(senderResumed.status));
    const retained = await readCurrentDeliveryStatus();
    assert.equal(retained?.status, 'ready', 'outgoing text must remain readable after foreground handoff');
    assert.ok(retained.items?.some(item => item.messageId === sent.messageId &&
      ['queued', 'delivery-uncertain', 'relay-accepted', 'device-delivered', 'read'].includes(item.deliveryStatus)),
    'foreground handoff lost the exact staged outgoing text');
  }
  try {
    let nextReceiverWake = 0;
    const published = reply => reply?.status === 'ready' && reply.items?.some(item => item.messageId === sent.messageId &&
      ['relay-accepted', 'device-delivered', 'read'].includes(item.deliveryStatus));
    // Keep the sender in the foreground until Relay publication is durable.
    // The receiving installed window cannot fetch and ACK this message until
    // its own foreground interval begins below.
    await eventually(async () => {
      const current = await readCurrentDeliveryStatus();
      if (published(current)) return current;
      // Both installed profiles share one Windows desktop. Foreground loss
      // suspends protected work. A managed consent retry can wait up to 30 s,
      // so each side needs an uninterrupted foreground interval to finish it.
      if (managed && Date.now() >= nextReceiverWake) {
        const resumed = await receiver.call('resumeFriendsConversation');
        assert.ok(!['locked', 'unavailable'].includes(resumed.status));
        await new Promise(resolve => setTimeout(resolve, 35_000));
        const senderResumed = await sender.call('resumeFriendsConversation');
        assert.ok(!['locked', 'unavailable'].includes(senderResumed.status));
        await new Promise(resolve => setTimeout(resolve, 35_000));
        nextReceiverWake = Date.now() + 5_000;
      }
      return readCurrentDeliveryStatus();
    },
      published, 'installed text Relay publication', managed ? 300_000 : 120_000);
  } catch (error) {
    const currentOpen = await sender.call('openFriendsConversation', receiver.identity.profileId).catch(() => null);
    const latestStatus = currentOpen?.deliveryToken
      ? await sender.call('readFriendsDeliveryStatuses', receiver.identity.profileId,
        currentOpen.deliveryToken, [sent.messageId]).catch(() => null) : null;
    const relayAckCount = await readRelayAckCount(sender.identity.profileId).catch(() => null);
    const diagnostics = currentOpen?.draftToken
      ? await sender.call('readFriendsRelayDiagnostics', receiver.identity.profileId, currentOpen.draftToken)
        .catch(diagnosticError => ({ status: 'unavailable', reason: diagnosticError.message })) : null;
    const receiverOpen = await receiver.call('openFriendsConversation', sender.identity.profileId).catch(() => null);
    const receiverDiagnostics = receiverOpen?.draftToken
      ? await receiver.call('readFriendsRelayDiagnostics', sender.identity.profileId, receiverOpen.draftToken)
        .catch(diagnosticError => ({ status: 'unavailable', reason: diagnosticError.message })) : null;
    const textStages = sender.stderr.match(/FRIENDS_STOCK_QA_TEXT [a-z0-9-]+ [A-Za-z0-9_-]+/gu)?.slice(-32) ?? [];
    throw new Error(`${error.message}; ${JSON.stringify({ latestStatus, relayAckCount, diagnostics, receiverDiagnostics,
      textStages,
      senderPhase: sender.phase, receiverPhase: receiver.phase })}`);
  }
  try {
    let nextReceiverWake = 0;
    await eventually(async () => {
      if (managed && Date.now() >= nextReceiverWake) {
        // Publication may finish while the sender owns the only native
        // foreground. Give the receiver's protected inbox a full interval
        // before asking whether the authenticated message was committed.
        const resumed = await receiver.call('resumeFriendsConversation');
        assert.ok(!['locked', 'unavailable'].includes(resumed.status));
        await new Promise(resolve => setTimeout(resolve, 35_000));
        nextReceiverWake = Date.now() + 5_000;
      }
      return receiver.call('openFriendsConversation', sender.identity.profileId);
    }, page => page?.status === 'ready' && page.items?.some(item => item.text === message),
    'received authenticated text', managed ? 180_000 : 90_000);
  } catch (error) {
    const senderOpen = await sender.call('openFriendsConversation', receiver.identity.profileId).catch(() => null);
    const senderDiagnostics = senderOpen?.draftToken
      ? await sender.call('readFriendsRelayDiagnostics', receiver.identity.profileId, senderOpen.draftToken).catch(() => null) : null;
    const receiverOpen = await receiver.call('openFriendsConversation', sender.identity.profileId).catch(() => null);
    const receiverDiagnostics = receiverOpen?.draftToken
      ? await receiver.call('readFriendsRelayDiagnostics', sender.identity.profileId, receiverOpen.draftToken).catch(() => null) : null;
    throw new Error(`${error.message}; ${JSON.stringify({ senderDiagnostics, receiverDiagnostics,
      relayAckCount: await readRelayAckCount(sender.identity.profileId).catch(() => null),
      senderPhase: sender.phase, receiverPhase: receiver.phase })}`);
  }
  if (!managed) {
    await eventually(() => readRelayAckCount(sender.identity.profileId), count => count > acknowledgedBeforeText,
      'installed text transport acknowledgement', 60_000);
  } else {
    writeFileSync(path.join(input.barrierDir, 'text-committed'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-text-receipt')), Boolean,
      'managed Relay reopen before device receipt', 120_000);
  }
  let nextReceiptReceiverWake = 0;
  const receiptDelivered = reply => reply?.status === 'ready' && reply.items?.some(item => item.messageId === sent.messageId &&
    ['device-delivered', 'read'].includes(item.deliveryStatus));
  await eventually(async () => {
    // Saving the text and its exact encrypted receipt is atomic, but the
    // receiver may lose foreground before publishing that receipt while Host
    // advances F/C. Give both the receipt publisher and the sender's inbox
    // an uninterrupted foreground interval around a bounded consent retry.
    if (managed && Date.now() >= nextReceiptReceiverWake) {
      const resumed = await receiver.call('resumeFriendsConversation');
      assert.ok(!['locked', 'unavailable'].includes(resumed.status));
      await new Promise(resolve => setTimeout(resolve, 35_000));
      const afterReceiver = await readCurrentDeliveryStatus();
      if (receiptDelivered(afterReceiver)) return afterReceiver;
      const senderResumed = await sender.call('resumeFriendsConversation');
      assert.ok(!['locked', 'unavailable'].includes(senderResumed.status));
      await new Promise(resolve => setTimeout(resolve, 35_000));
      nextReceiptReceiverWake = Date.now() + 5_000;
    }
    return readCurrentDeliveryStatus();
  }, receiptDelivered,
  'authenticated device receipt', managed ? 240_000 : 90_000);
  if (!managed) {
    const roster = await receiver.call('listFriendsOwnDevices', receiver.identity.profileId);
    assert.equal(roster.status, 'ready', 'installed receiver roster unavailable for preview publication check');
    const localDevices = roster.devices.filter(device => device.current === true);
    assert.equal(localDevices.length, 1, 'installed receiver must identify exactly one current device');
    try {
      await eventually(() => readRelayPreviewCount(localDevices[0].deviceId), count => count > 0,
        'installed signed receiver preview capability publication', 30_000);
    } catch (error) {
      const stages = receiver.stderr.match(/FRIENDS_STOCK_QA_PREVIEW [^\r\n]*/gu)?.slice(-8) ?? [];
      throw new Error(`${error.message}; receiver preview stages: ${JSON.stringify(stages)}`, { cause: error });
    }
    assert.equal(await readOriginalFetchCount(), 0, 'preview capability publication fetched the encrypted original');
  }
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'text-received'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-b38-start')), Boolean,
      'managed Host disclosure bootstrap after ordinary text', 120_000);
    for (const [index, client] of clients.entries()) {
      const peerId = clients[1 - index].identity.profileId;
      const pinned = await client.call('installFriendsCommonCommunityHostPin', peerId,
        input.communityHostBundle, input.communityHostFingerprint);
      assert.deepEqual(pinned,
        { status: 'ready', issuerKeyId: input.communityHostFingerprint },
        'Installed Community Host pin was not accepted from independent Manager export');
    }
    for (const [index, client] of clients.entries()) {
      const peerId = clients[1 - index].identity.profileId;
      const result = await client.callWithConfirmation('activateFriendsCommonCommunity',
        peerId, input.communityHostBundle);
      assert.ok(['waiting', 'waiting-peer'].includes(result?.status),
        `Installed Community consent ${index + 1} was not recorded: ${JSON.stringify(result)}`);
      writeFileSync(path.join(input.barrierDir, `b38-consent-${index + 1}`), result.status, { flag: 'wx' });
      await eventually(() => existsSync(path.join(input.barrierDir, `continue-b38-consent-${index + 1}`)),
        Boolean, `managed Host reopen after Community consent ${index + 1}`, 120_000);
    }
    for (const [index, client] of clients.entries()) {
      const peerId = clients[1 - index].identity.profileId;
      const card = await eventually(() => client.call('readFriendsCommonCommunityCard',
        peerId, input.communityHostBundle), result => result?.status === 'ready',
      `installed Community card ${index + 1}`, 120_000);
      assert.equal(card.status, 'ready');
      writeFileSync(path.join(input.barrierDir, `b38-card-${index + 1}`), 'ready', { flag: 'wx' });
    }
    const revoked = await clients[0].callWithConfirmation('revokeFriendsCommonCommunity',
      clients[1].identity.profileId, input.communityHostBundle);
    assert.equal(revoked?.status, 'revoked', 'Installed Community revoke remained local or ambiguous');
    writeFileSync(path.join(input.barrierDir, 'b38-revoked'), 'revoked', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-b38-revoked')), Boolean,
      'managed Host reopen after Community revoke', 120_000);
    for (const [index, client] of clients.entries()) {
      const peerId = clients[1 - index].identity.profileId;
      const card = await eventually(() => client.call('readFriendsCommonCommunityCard',
        peerId, input.communityHostBundle), result => result?.status === 'unavailable',
      `installed Community revoke closes card ${index + 1}`, 120_000);
      assert.equal(card.status, 'unavailable');
    }
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-attachment-send')), Boolean,
      'managed Relay reopen before attachment', 120_000);
  }
  const attachmentName = `installed-friends-${Date.now().toString(36)}.png`;
  const attachmentOpen = await sender.call('openFriendsConversation', receiver.identity.profileId);
  assert.equal(attachmentOpen.status, 'ready');
  assert.ok(attachmentOpen.canSendGallery && attachmentOpen.attachmentToken,
    'installed Friends gallery is unavailable on the managed Relay');
  await sender.focus('installed attachment selection');
  const selectedFile = await sender.evaluate(`(async () => {
    const canvas = document.createElement('canvas');
    canvas.width = 2; canvas.height = 2;
    const context = canvas.getContext('2d');
    context.fillStyle = '#2457a9'; context.fillRect(0, 0, 2, 2);
    context.fillStyle = '#f1b930'; context.fillRect(1, 1, 1, 1);
    const blob = await new Promise(resolve => canvas.toBlob(resolve, 'image/png'));
    if (!blob || blob.type !== 'image/png') throw new Error('PNG fixture encoding failed');
    const bytes = new Uint8Array(await blob.arrayBuffer());
    const selection = await window.desktop.pasteFriendsGallery({
      peerId: ${JSON.stringify(receiver.identity.profileId)}, token: ${JSON.stringify(attachmentOpen.attachmentToken)},
      files: [{ name: ${JSON.stringify(attachmentName)}, bytes }],
    });
    return { selection, bytes: Array.from(bytes) };
  })()`);
  assert.equal(selectedFile.selection?.status, 'selected',
    `installed attachment selection: ${JSON.stringify(selectedFile.selection)}`);
  assert.equal(selectedFile.selection.attachments?.length, 1);
  assert.equal(selectedFile.selection.attachments[0].name, attachmentName);
  assert.equal(selectedFile.selection.attachments[0].mediaType, 'image/png');
  // Pasting publishes a timeline change. The installed renderer may reopen
  // the conversation and rotate its one-use attachment audience before the
  // next CDP call. Restore the exact protected draft under the current token.
  const refreshedAttachment = await sender.call('openFriendsConversation', receiver.identity.profileId);
  assert.equal(refreshedAttachment.status, 'ready');
  assert.ok(refreshedAttachment.canSendGallery && refreshedAttachment.attachmentToken);
  const restoredDraft = await sender.call('getFriendsGalleryDraft', {
    peerId: receiver.identity.profileId, token: refreshedAttachment.attachmentToken,
  });
  assert.equal(restoredDraft.status, 'selected', `installed attachment draft restore: ${JSON.stringify(restoredDraft)}`);
  assert.deepEqual(restoredDraft.attachments, selectedFile.selection.attachments,
    'installed attachment draft changed after conversation refresh');
  assert.equal(restoredDraft.draftToken, selectedFile.selection.draftToken);
  const sentFile = await sender.call('sendFriendsGallery', {
    peerId: receiver.identity.profileId, token: refreshedAttachment.attachmentToken,
    draftToken: restoredDraft.draftToken, caption: '',
  });
  assert.equal(sentFile.status, 'queued', `installed attachment queue: ${JSON.stringify(sentFile)}`);
  let publishedFile;
  try {
    publishedFile = await eventually(() => sender.call('openFriendsConversation', receiver.identity.profileId), page =>
      page?.status === 'ready' && page.items?.some(item => item.direction === 'outgoing' &&
        item.attachment?.name === attachmentName && ['relay-accepted', 'device-delivered', 'read'].includes(item.deliveryStatus)),
    'installed encrypted attachment Relay publication', 150_000);
  } catch (error) {
    const stages = sender.stderr.match(/FRIENDS_STOCK_QA_FILE [A-Za-z0-9_-]+ [A-Za-z0-9_-]+/gu)?.slice(-12) ?? [];
    const current = await sender.call('openFriendsConversation', receiver.identity.profileId).catch(() => null);
    const diagnostics = current?.draftToken
      ? await sender.call('readFriendsRelayDiagnostics', receiver.identity.profileId, current.draftToken)
        .catch(diagnosticError => ({ status: 'unavailable', reason: diagnosticError.message })) : null;
    throw new Error(`${error.message}; file stages: ${stages.join(', ') || 'none'}; ` +
      `sender diagnostics: ${JSON.stringify(diagnostics)}`, { cause: error });
  }
  const attachmentMessage = publishedFile.items.find(item => item.direction === 'outgoing' &&
    item.attachment?.name === attachmentName);
  assert.match(attachmentMessage.messageId, /^[a-f0-9]{64}$/u);
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'attachment-committed'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-attachment-receive')), Boolean,
      'managed Relay reopen before attachment receive', 120_000);
  }
  await receiver.call('resumeFriendsConversation');
  await eventually(() => receiver.call('openFriendsConversation', sender.identity.profileId), page =>
    page?.status === 'ready' && page.items?.some(item => item.messageId === attachmentMessage.messageId &&
      item.attachment?.name === attachmentName && item.attachment.mediaType === 'image/png'),
  'installed authenticated attachment notification', 90_000);
  const peerId = sender.identity.profileId;
  const peerRow = `Array.from(document.querySelectorAll('.friends-directory-conversation')).find(row => {
    const label = row.getAttribute('aria-label');
    return label === ${JSON.stringify(peerId)} || label?.endsWith(${JSON.stringify(', ' + peerId)});
  })`;
  async function openRenderedConversation(description) {
    await receiver.focus(description);
    await receiver.evaluate('document.querySelector(".member-home")?.click(); true');
    await eventually(() => receiver.evaluate('Boolean(document.querySelector(".friends-nav-friends"))'),
      Boolean, 'installed Friends navigation', 30_000);
    await receiver.evaluate('document.querySelector(".friends-nav-friends").click(); true');
    await eventually(() => receiver.evaluate(`Boolean(${peerRow})`), Boolean,
      'installed received conversation row', 30_000);
    await receiver.evaluate(`(${peerRow}).click(); true`);
  }
  if (!managed) {
    // The source-qualified stock profile and this disposable Relay both opt in
    // to addressed v5 previews. Verify the pending JPEG before any original
    // download request is made by this Client.
    let pendingPreview;
    try {
      pendingPreview = await eventually(() => receiver.call('openFriendsConversation', sender.identity.profileId), page =>
        page?.status === 'ready' && page.items?.some(item => item.messageId === attachmentMessage.messageId &&
          item.attachmentThumbnailAvailable === true),
      'installed addressed preview before original download', 30_000);
    } catch (error) {
      const markers = [sender.stderr, receiver.stderr].map(value =>
        value.match(/FRIENDS_STOCK_QA_PREVIEW [^\r\n]*/gu)?.slice(-4) ?? []);
      throw new Error(`${error.message}; preview stages: ${JSON.stringify(markers)}`, { cause: error });
    }
    assert.ok(pendingPreview.items.some(item => item.messageId === attachmentMessage.messageId &&
      item.attachmentThumbnailAvailable === true));
    await receiver.focus('installed pending attachment thumbnail');
    const thumbnail = await receiver.evaluate(`(async () => {
      const result = await window.desktop.previewFriendsAttachment({
        peerId: ${JSON.stringify(sender.identity.profileId)}, messageId: ${JSON.stringify(attachmentMessage.messageId)},
        thumbnail: true,
      });
      return result.status === 'ready'
        ? { status: result.status, mediaType: result.mediaType, bytes: Array.from(new Uint8Array(result.bytes)) }
        : { status: result.status };
    })()`);
    assert.equal(thumbnail.status, 'ready', `installed pending thumbnail: ${JSON.stringify(thumbnail)}`);
    assert.equal(thumbnail.mediaType, 'image/jpeg');
    assert.ok(thumbnail.bytes.length > 3 && thumbnail.bytes.length <= 12_288);
    assert.deepEqual(thumbnail.bytes.slice(0, 3), [0xff, 0xd8, 0xff]);
    await openRenderedConversation('rendered pending attachment thumbnail');
    await eventually(() => receiver.evaluate(`Boolean(document.querySelector(
      '.friends-conversations-messages [id$="incoming:${attachmentMessage.messageId}"] .friends-attachment-thumbnail')?.naturalWidth)`),
    Boolean, 'installed JPEG thumbnail rendered before original download', 30_000);
    assert.equal(await readOriginalFetchCount(), 0, 'pending thumbnail fetched the encrypted original');
  }
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'attachment-received'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-attachment-download')), Boolean,
      'managed Relay reopen before attachment download', 120_000);
  }
  const download = await receiver.call('requestFriendsAttachmentDownload', {
    peerId: sender.identity.profileId, messageId: attachmentMessage.messageId,
  });
  assert.equal(download.status, 'queued', `installed attachment download: ${JSON.stringify(download)}`);
  const previewExpression = `(async () => {
    const result = await window.desktop.previewFriendsAttachment({
      peerId: ${JSON.stringify(sender.identity.profileId)}, messageId: ${JSON.stringify(attachmentMessage.messageId)},
    });
    return result.status === 'ready'
      ? { status: result.status, mediaType: result.mediaType, bytes: Array.from(new Uint8Array(result.bytes)) }
      : { status: result.status };
  })()`;
  await receiver.focus('installed attachment preview');
  let downloadedFile;
  try {
    downloadedFile = await eventually(() => receiver.evaluate(previewExpression),
      result => result?.status === 'ready', 'installed decrypted attachment preview', 150_000);
  } catch (error) {
    const page = await receiver.call('openFriendsConversation', sender.identity.profileId).catch(() => null);
    const row = page?.items?.find(item => item.messageId === attachmentMessage.messageId);
    const diagnostics = page?.draftToken
      ? await receiver.call('readFriendsRelayDiagnostics', sender.identity.profileId, page.draftToken).catch(() => null) : null;
    const stages = receiver.stderr.match(/FRIENDS_STOCK_QA_INBOX_FILE [a-z0-9-]+ [A-Za-z0-9_-]+/gu)?.slice(-16) ?? [];
    throw new Error(`${error.message}; ${JSON.stringify({ downloadRequest: download.status,
      item: row && { attachmentDownload: row.attachmentDownload, attachmentExpiresAtMs: row.attachmentExpiresAtMs,
        attachmentRequestExpiresAtMs: row.attachmentRequestExpiresAtMs, deliveryStatus: row.deliveryStatus },
      diagnostics, stages })}`, { cause: error });
  }
  assert.equal(downloadedFile.mediaType, 'image/png');
  assert.deepEqual(downloadedFile.bytes, selectedFile.bytes, 'received attachment bytes differ from selected PNG');
  if (!managed) assert.ok(await readOriginalFetchCount() > 0, 'explicit original download never reached Relay');
  await Promise.all(clients.map(client => client.close()));
  for (const client of clients) await client.start();
  for (const client of clients) assert.deepEqual(
    await client.call('readFriendsCommonCommunityAvailability'), { status: 'ready' },
    'Installed B38 QA capability changed after protected profile reopen');
  const reopened = await eventually(
    () => sender.call('openFriendsConversation', receiver.identity.profileId),
    page => page?.status === 'ready', 'outgoing SQLCipher history after installed restart', 30_000);
  assert.ok(reopened.items?.some(item => item.messageId === sent.messageId && item.text === message),
    'SQLCipher reopen lost the authenticated outgoing message');
  const reopenedAttachment = await eventually(
    () => receiver.call('openFriendsConversation', sender.identity.profileId),
    page => page?.status === 'ready', 'incoming SQLCipher history after installed restart', 30_000);
  assert.ok(reopenedAttachment.items?.some(item => item.messageId === attachmentMessage.messageId &&
    item.attachment?.name === attachmentName), 'SQLCipher reopen lost the authenticated attachment');
  const reopenedPreview = await receiver.evaluate(previewExpression);
  assert.equal(reopenedPreview.status, 'ready', `installed attachment reopen: ${JSON.stringify(reopenedPreview)}`);
  assert.deepEqual(reopenedPreview.bytes, selectedFile.bytes, 'protected attachment bytes changed after restart');
  // The protected inbox assertion above proves receipt, but the installed
  // renderer must also expose that same text through the ordinary Paw route.
  await openRenderedConversation('rendered received text');
  await eventually(() => receiver.evaluate(`Array.from(document.querySelectorAll(
    '.friends-conversations-messages .member-message-text')).some(row =>
      row.textContent?.trim() === ${JSON.stringify(message)})`), Boolean,
  'authenticated text rendered in installed Friends conversation', 30_000);
  if (managed) {
    for (const [index, client] of clients.entries()) {
      assert.deepEqual(await client.call('readFriendsCommonCommunityAvailability'), { status: 'ready' },
        'Installed B38 QA lane was lost after SQLCipher reopen');
      const card = await client.call('readFriendsCommonCommunityCard',
        clients[1 - index].identity.profileId, input.communityHostBundle);
      assert.equal(card?.status, 'unavailable',
        'Installed Community revoke was resurrected after SQLCipher reopen');
    }
    writeFileSync(path.join(input.barrierDir, 'clients-reopened'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-post-reopen-send')), Boolean,
      'managed Relay recovery after installed Client restart', 600_000);
  }
  const postReopenText = 'Installed post-restart delivery ' + Date.now().toString(36);
  const postReopenOpen = await sender.call('openFriendsConversation', receiver.identity.profileId);
  assert.equal(postReopenOpen.status, 'ready');
  assert.ok(postReopenOpen.sendToken && postReopenOpen.deliveryToken);
  let postReopenSend = await sender.call('sendFriendsConversation', receiver.identity.profileId,
    postReopenText, postReopenOpen.sendToken);
  if (postReopenSend.status === 'invalid-request') {
    // A renderer refresh may replace the one-use token before handoff. This
    // exact refusal stages no ciphertext, so one fresh explicit send is safe.
    await sender.focus('refresh post-restart send scope');
    postReopenSend = await sender.evaluate(`(async () => {
      const peerId = ${JSON.stringify(receiver.identity.profileId)};
      const page = await window.desktop.openFriendsConversation(peerId);
      if (page?.status !== 'ready' || !page.sendToken) return { status: 'unavailable' };
      return window.desktop.sendFriendsConversation(peerId, ${JSON.stringify(postReopenText)}, page.sendToken);
    })()`);
  }
  assert.ok(['queued', 'recovered'].includes(postReopenSend.status),
    `installed post-restart send: ${JSON.stringify(postReopenSend)}`);
  assert.notEqual(postReopenSend.messageId, sent.messageId,
    'post-restart send reused the earlier message ID');
  const postReopenSenderPage = await sender.call('openFriendsConversation', receiver.identity.profileId);
  assert.ok(postReopenSenderPage.items?.some(item => item.messageId === postReopenSend.messageId &&
    item.text === postReopenText), 'protected post-restart send did not commit the new text');
  let postReopenDeliveryToken = postReopenOpen.deliveryToken;
  async function postReopenDelivery() {
    let reply = await sender.call('readFriendsDeliveryStatuses', receiver.identity.profileId,
      postReopenDeliveryToken, [postReopenSend.messageId]);
    if (reply?.status !== 'invalid-request') return reply;
    const current = await sender.call('openFriendsConversation', receiver.identity.profileId);
    assert.equal(current.status, 'ready');
    assert.ok(current.deliveryToken);
    postReopenDeliveryToken = current.deliveryToken;
    reply = await sender.call('readFriendsDeliveryStatuses', receiver.identity.profileId,
      postReopenDeliveryToken, [postReopenSend.messageId]);
    return reply;
  }
  const hasPostReopenStatus = statuses => reply => reply?.status === 'ready' &&
    reply.items?.some(item => item.messageId === postReopenSend.messageId &&
      statuses.includes(item.deliveryStatus));
  await eventually(async () => {
    const current = await postReopenDelivery();
    if (hasPostReopenStatus(['relay-accepted', 'device-delivered', 'read'])(current)) return current;
    const resumed = await sender.call('resumeFriendsConversation');
    assert.ok(!['locked', 'unavailable'].includes(resumed.status));
    await new Promise(resolve => setTimeout(resolve, managed ? 35_000 : 5_000));
    return postReopenDelivery();
  }, hasPostReopenStatus(['relay-accepted', 'device-delivered', 'read']),
  'post-restart Relay publication', managed ? 300_000 : 120_000);
  await eventually(async () => {
    const resumed = await receiver.call('resumeFriendsConversation');
    assert.ok(!['locked', 'unavailable'].includes(resumed.status));
    await new Promise(resolve => setTimeout(resolve, managed ? 35_000 : 5_000));
    return receiver.call('openFriendsConversation', sender.identity.profileId);
  }, page => page?.status === 'ready' && page.items?.some(item => item.text === postReopenText),
  'post-restart authenticated receive', managed ? 240_000 : 90_000);
  await eventually(async () => {
    const current = await postReopenDelivery();
    if (hasPostReopenStatus(['device-delivered', 'read'])(current)) return current;
    const receiverResumed = await receiver.call('resumeFriendsConversation');
    assert.ok(!['locked', 'unavailable'].includes(receiverResumed.status));
    await new Promise(resolve => setTimeout(resolve, managed ? 35_000 : 5_000));
    const senderResumed = await sender.call('resumeFriendsConversation');
    assert.ok(!['locked', 'unavailable'].includes(senderResumed.status));
    await new Promise(resolve => setTimeout(resolve, managed ? 35_000 : 5_000));
    return postReopenDelivery();
  }, hasPostReopenStatus(['device-delivered', 'read']),
  'post-restart authenticated device receipt', managed ? 300_000 : 120_000);
  console.log(JSON.stringify({ result: managed ? 'FRIENDS_MANAGED_INSTALLED_RELAY_E2E_PASS' : 'FRIENDS_STOCK_INSTALLED_RELAY_E2E_PASS',
    profiles: clients.map(client => client.identity.profileId), relayId: input.relayId, syntheticPublicAlias: true,
    internetReachabilityQualified: false, messageId: sent.messageId, receiptQualified: true,
    attachmentQualified: true, attachmentReopenQualified: true,
    pendingPreviewIPCQualified: !managed, pendingPreviewUIQualified: !managed,
    pendingOriginalFetchZeroQualified: !managed,
    renderedConversationUIQualified: true, postReopenDeliveryQualified: true,
    sharedCommunityInstalledConsentCardRevokeQualified: managed,
    sharedCommunityQACapabilityQualified: true, sharedCommunityDisclosureQualified: false,
    managedRelayRestartQualified: managed, managedRelayQualified: managed }));
} finally {
  for (const client of clients) await client.close();
}
