import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import path from 'node:path';
import { friendsStockProbeEnv } from './friends-stock-probe-env.mjs';
import { requireInstalledMainForeground } from './friends-stock-main-foreground.mjs';

// Shared installed Client controller. Each QA script owns its profile and
// passes the exact confirmation policy; the ordinary stock scenario is unchanged.
export function installedFriendsClient({ input, clients, eventually, approveModal, dismissOutcomeNotice, outcomeNotices = {} }) {
class InstalledClient {
  constructor(profile) { this.profile = profile; this.id = 0; this.pending = new Map(); this.stderr = ''; this.phase = 'startup'; }
  async start({ allowMissingIdentity = false } = {}) {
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
    if (allowMissingIdentity) assert.equal(this.identity, null, 'New installed device already has a Friends identity');
    else assert.match(this.identity?.profileId ?? '', /^[a-f0-9]{64}$/u);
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
    approveModal(this.mainPid, null, { name, args });
    this.phase = `confirmation-result:${name}`;
    const outcome = await this.evaluate('window.__stockRelayConfirmation');
    dismissOutcomeNotice(this.mainPid, outcomeNotices[name]?.[outcome?.status]);
    return outcome;
  }
  async callDeviceLinkWithConfirmation(action, args, fingerprint) {
    assert.ok(['approve', 'adopt'].includes(action));
    assert.ok(Array.isArray(args));
    await this.focus(`linkFriendsDevice:${action}`);
    this.phase = `confirmation-start:linkFriendsDevice:${action}`;
    await this.evaluate(`window.__stockRelayConfirmation = window.desktop.linkFriendsDevice(...${JSON.stringify([action, ...args])}); true`);
    approveModal(this.mainPid, { role: action === 'approve' ? 'writer' : 'joining', fingerprint });
    this.phase = `confirmation-result:linkFriendsDevice:${action}`;
    return this.evaluate('window.__stockRelayConfirmation');
  }
  async chooseOwnDeviceRelay(token, route) {
    assert.match(token, /^[a-f0-9]{32}$/u);
    assert.match(route?.tlsFingerprint ?? '', /^[a-f0-9]{64}$/u);
    await this.focus('applyFriendsOwnDeviceRelay');
    this.phase = 'confirmation-start:applyFriendsOwnDeviceRelay';
    await this.evaluate(`window.__stockRelayConfirmation = window.desktop.applyFriendsOwnDeviceRelay(${JSON.stringify(token)}); true`);
    approveModal(this.mainPid, { role: 'route', fingerprint: route.tlsFingerprint });
    this.phase = 'confirmation-result:applyFriendsOwnDeviceRelay';
    return this.evaluate('window.__stockRelayConfirmation');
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

return InstalledClient;
}
