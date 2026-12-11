import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once, on } from 'node:events';
import { closeSync, openSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const chromium = process.env.PAWTALK_CHROMIUM_EXE;
const appDirectory = fileURLToPath(new URL('../', import.meta.url));
const fixturePath = '/friends-settings-visual-test.html';
const fixture = `<!doctype html><html lang="ru"><head><meta charset="UTF-8"></head><body>
<div id="root"></div><output id="test-result"></output><script type="module">
import { createElement } from 'react';
import { createRoot } from 'react-dom/client';
import { FriendsProfileDetails } from '/src/FriendsProfileDetails.tsx';
import { FriendsRelayNodes } from '/src/FriendsRelayNodes.tsx';
import { FriendsNotificationDialog } from '/src/FriendsNotificationDialog.tsx';
import { FriendsDeliveryDialog } from '/src/FriendsMessageDelivery.tsx';
import { initializeLanguage, t } from '/src/i18n.ts';
import { applyTheme, defaultTheme, themePresets } from '/src/theme.ts';
import '/src/home.css';
import '/src/style.css';
import '/src/interface.css';

let language = 'ru';
window.desktop = { getLanguage: async () => language };
const profileId = 'a'.repeat(64);
const route = { origin:'https://relay.example.test', relayId:'1'.repeat(64), generationId:'2'.repeat(64), tlsFingerprint:'3'.repeat(64) };
const details = { nickname:'Long local profile name', avatar:null, bio:'Two lines of local profile details', customStatus:'Available',
  presence:'available', shareLastActivity:true, showSharedCommunity:true };
const onClear = () => () => {};
const root = createRoot(document.getElementById('root'));
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
async function until(probe, message) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const value = probe();
    if (value) return value;
    await delay(20);
  }
  throw new Error(message);
}
function check(condition, message) { if (!condition) throw new Error(message); }
function App({ notification, delivery }) {
  return createElement('section', { className:'home-friends-profile' },
    createElement('h1', null, t('Личный профиль PawTalk')),
    createElement(FriendsProfileDetails, { profileId, get:async () => ({ status:'ready', details }),
      set:async () => ({ status:'ready', details }), onClear }),
    createElement(FriendsRelayNodes, { list:async () => ({ status:'ready', items:[{
      peerProfileId:'4'.repeat(64), route, alias:'Confirmed contact with a long display name', blocked:false,
    }], nextCursor:null }), onClear, onBack() {} }),
    notification && createElement(FriendsNotificationDialog, { peerId:null,
      get:async () => ({ status:'ready', preferences:{ mode:'all', preview:'generic', muteUntilMs:null } }),
      set:async () => ({ status:'updated' }), onClear, onClose() {}, onPrivacyDismiss() {} }),
    delivery && createElement(FriendsDeliveryDialog, { message:delivery, peer:profileId, onClose() {} }));
}
const rgb = hex => 'rgb(' + hex.slice(1).match(/../g).map(part => parseInt(part, 16)).join(', ') + ')';
function inspectControls(scope, name) {
  const width = document.documentElement.clientWidth;
  check(document.documentElement.scrollWidth <= width + 1, name + ' caused horizontal page overflow');
  for (const element of scope.querySelectorAll('button, input:not([hidden]), select, textarea')) {
    element.scrollIntoView({ block:'nearest' });
    const rect = element.getBoundingClientRect();
    const style = getComputedStyle(element);
    check(rect.width > 0 && rect.left >= -1 && rect.right <= width + 1 &&
      rect.top >= -1 && rect.bottom <= innerHeight + 1 && style.visibility !== 'hidden' && style.display !== 'none',
      name + ' clipped or hid ' + element.tagName + ' (' + (element.textContent || element.getAttribute('aria-label') || '').slice(0, 40) + ')');
  }
}
async function run() {
  const reduced = new URL(location.href).searchParams.get('motion') === 'reduce';
  check(matchMedia('(prefers-reduced-motion: reduce)').matches === reduced,
    'Chromium did not apply the requested OS motion preference');
  const width = document.documentElement.clientWidth;
  for (const nextLanguage of ['ru', 'en']) {
    language = nextLanguage;
    await initializeLanguage();
    root.render(createElement(App, { notification:false }));
    const expectedHeading = nextLanguage === 'ru' ? 'Сведения и приватность Paw' : 'Paw profile details and privacy';
    await until(() => document.querySelector('.friends-profile-details form') && document.querySelector('.friends-relay-nodes table') &&
      document.querySelector('.friends-profile-details h2')?.textContent === expectedHeading,
    'Friends Settings controls or selected language did not load');
    const profile = document.querySelector('.home-friends-profile');
    const heading = profile.querySelector('.friends-profile-details h2');
    check(heading.textContent === expectedHeading,
      'Profile Settings heading did not use the selected language');
    check(![...profile.querySelectorAll('.friends-profile-details label')].some(label =>
      label.textContent?.includes(t('Разрешить показ общих Community'))),
    'Unqualified shared-Community disclosure control was visible');
    for (const palette of [defaultTheme, themePresets[5]]) {
      for (const fontSize of [12, 18]) {
        applyTheme({ ...palette, fontSize });
        check(getComputedStyle(profile).backgroundColor === rgb(palette.surface), 'Friends Settings ignored the active theme');
        check(getComputedStyle(profile.querySelector('h1')).fontSize === fontSize + 7 + 'px',
          'Friends Settings ignored the selected text size');
        inspectControls(profile, 'Friends Settings ' + nextLanguage + '/' + fontSize + 'px');
        const name = profile.querySelector('.friends-profile-details input[maxlength="64"]');
        name.focus();
        check(document.activeElement === name, 'Profile name control could not receive focus');
        const relayButton = profile.querySelector('.friends-relay-nodes .modal-actions button');
        relayButton.focus();
        check(document.activeElement === relayButton, 'Relay control could not receive focus');
        const duration = getComputedStyle(relayButton).transitionDuration.split(',').map(parseFloat);
        if (reduced) {
          check(duration.every(value => value === 0), 'Reduced motion left a button transition active');
          const toggle = profile.querySelector('.friends-profile-details .toggle-row input');
          check(getComputedStyle(toggle).transitionDuration.split(',').every(value => parseFloat(value) === 0) &&
            getComputedStyle(toggle, '::before').transitionDuration.split(',').every(value => parseFloat(value) === 0),
          'Reduced motion left a Friends privacy toggle transition active');
        }
      }
    }
    root.render(createElement(App, { notification:true }));
    const dialog = await until(() => document.querySelector('dialog.friends-notification-preferences[open] select'),
      'Notification Settings did not open');
    inspectControls(dialog.closest('dialog'), 'Notification Settings ' + nextLanguage);
    dialog.focus();
    check(document.activeElement === dialog, 'Notification control could not receive focus');
    root.render(createElement(App, { notification:false }));
    await until(() => !document.querySelector('dialog.friends-notification-preferences[open]'), 'Notification Settings did not close');
    for (const palette of [defaultTheme, themePresets[5]]) {
      applyTheme({ ...palette, fontSize:18 });
      for (const status of ['queued', 'sending', 'relay-accepted', 'device-delivered', 'read',
        'authorization-required', 'expired', 'delivery-uncertain']) {
        const message = { messageId:'f'.repeat(64), direction:'outgoing', text:'QA', sentAtMs:Date.now(),
          deliveryStatus: status === 'sending' ? 'queued' : status,
          ...(status === 'sending' && { sending:true }),
          ...(status === 'delivery-uncertain' && { relayWasAccepted:true, relayStorage:'volatile' }) };
        root.render(createElement(App, { notification:false, delivery:message }));
        const dialog = await until(() => {
          const current = document.querySelector('dialog[open][aria-label="' + t('Статус сообщения') + '"]');
          return current?.querySelector('[aria-current="step"]')?.dataset.deliveryStatus === status ? current : null;
        }, 'Delivery status dialog did not render ' + status);
        const steps = [...dialog.querySelectorAll('.friends-delivery-steps > li')];
        check(steps.length === 4 && steps.map(row => row.dataset.deliveryStatus).join(',') ===
          'queued,relay-accepted,device-delivered,read', 'Delivery legend changed with ' + status);
        check(dialog.querySelectorAll('[aria-current="step"]').length === 1 &&
          dialog.querySelector('.friends-delivery-next')?.textContent.includes(t('Что дальше')),
          'Delivery status lost its exact current state or next action: ' + status);
        if (['sending', 'authorization-required', 'expired', 'delivery-uncertain'].includes(status)) {
          check(dialog.querySelector('.friends-delivery-exception[aria-current="step"]')?.dataset.deliveryStatus === status,
            'Exceptional delivery status claimed a regular receipt: ' + status);
        }
        if (status === 'delivery-uncertain') {
          check(!dialog.querySelector('[data-delivery-status="device-delivered"]:not(.is-future)') &&
            !dialog.querySelector('[data-delivery-status="read"]:not(.is-future)'),
          'Unknown delivery was presented as a device or read receipt');
        }
        inspectControls(dialog, 'Delivery status ' + nextLanguage + '/' + status);
        dialog.focus();
        check(document.activeElement === dialog, 'Delivery dialog could not receive keyboard focus');
      }
      root.render(createElement(App, { notification:false }));
      await until(() => !document.querySelector('dialog[open][aria-label="' + t('Статус сообщения') + '"]'),
        'Delivery dialog did not close');
    }
  }
  return { width, reduced };
}
run().then(value => { document.getElementById('test-result').textContent = 'VISUAL_PASS:' + JSON.stringify(value); },
  error => { document.getElementById('test-result').textContent = 'VISUAL_FAIL:' + error.message; });
</script></body></html>`;

async function findTarget(profile, fixtureURL, signal) {
  for (;;) {
    signal.throwIfAborted();
    try {
      const activePort = await readFile(path.join(profile, 'DevToolsActivePort'), 'utf8');
      const port = Number(activePort.split(/\r?\n/, 1)[0]);
      if (Number.isInteger(port) && port > 0) {
        const origin = `127.0.0.1:${port}`;
        const response = await fetch(`http://${origin}/json/list`, { signal });
        const pages = await response.json();
        const page = pages.find(item => item.type === 'page' && item.url === fixtureURL);
        if (page) {
          const target = new URL(page.webSocketDebuggerUrl);
          if (target.protocol === 'ws:' && target.host === origin) return target.href;
        }
      }
    } catch (error) {
      if (signal.aborted) throw signal.reason;
      if (!['ENOENT', 'EBUSY', 'ECONNREFUSED'].includes(error.code ?? error.cause?.code)) throw error;
    }
    await delay(50);
  }
}

async function evaluate(socket, id, expression, signal) {
  const replies = on(socket, 'message', { signal, close:['close'] });
  try {
    socket.send(JSON.stringify({ id, method:'Runtime.evaluate', params:{ expression, awaitPromise:true, returnByValue:true } }));
    for await (const [event] of replies) {
      const message = JSON.parse(event.data);
      if (message.id !== id) continue;
      const error = message.error ?? message.result?.exceptionDetails;
      if (error) throw new Error(JSON.stringify(error));
      return message.result.result.value;
    }
  } finally {
    await replies.return();
  }
  throw new Error('Chromium closed its DevTools connection');
}

async function command(socket, id, method, params, signal) {
  const replies = on(socket, 'message', { signal, close:['close'] });
  try {
    socket.send(JSON.stringify({ id, method, params }));
    for await (const [event] of replies) {
      const message = JSON.parse(event.data);
      if (message.id !== id) continue;
      if (message.error) throw new Error(`${method}: ${JSON.stringify(message.error)}`);
      return message.result;
    }
  } finally {
    await replies.return();
  }
  throw new Error(`Chromium closed during ${method}`);
}

test('Friends Settings respect viewport, language, theme and OS motion in Chromium', {
  skip: chromium ? false : 'Set PAWTALK_CHROMIUM_EXE to installed Chromium', timeout:120_000,
}, async () => {
  const { createServer } = await import('vite');
  const serverDirectory = await mkdtemp(path.join(tmpdir(), 'pawtalk-friends-vite-'));
  assert.equal(path.dirname(serverDirectory), tmpdir());
  const server = await createServer({ configFile:path.join(appDirectory, 'vite.config.ts'), cacheDir:path.join(serverDirectory, 'cache'),
    server:{ port:0, strictPort:true, ws:false }, plugins:[{ name:'friends-settings-visual-fixture', configureServer(vite) {
      vite.middlewares.use((request, response, next) => {
        if (!request.url?.startsWith(fixturePath)) return next();
        vite.transformIndexHtml(fixturePath, fixture).then(html => {
          response.setHeader('Content-Type', 'text/html; charset=utf-8');
          response.end(html);
        }).catch(next);
      });
    } }] });
  await server.listen(0);
  const { port } = server.httpServer.address();
  const results = [];
  try {
    for (const scenario of [{ width:1280, height:800, reduced:false }, { width:820, height:640, reduced:true },
      { width:520, height:720, reduced:true }]) {
      const directory = await mkdtemp(path.join(tmpdir(), 'pawtalk-friends-visual-'));
      assert.equal(path.dirname(directory), tmpdir());
      const profile = path.join(directory, 'chrome-profile');
      const fixtureURL = `http://127.0.0.1:${port}${fixturePath}?motion=${scenario.reduced ? 'reduce' : 'normal'}`;
      const logFile = path.join(directory, 'chrome.log');
      const errorFile = openSync(logFile, 'w');
      let child;
      try {
        child = spawn(chromium, ['--headless=new', '--disable-gpu', '--disable-background-networking', '--disable-sync',
          '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--no-proxy-server',
          '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
          `--window-size=${scenario.width},${scenario.height}`,
          '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank'],
        { cwd:appDirectory, windowsHide:true, stdio:['ignore', 'ignore', errorFile] });
      } finally { closeSync(errorFile); }
      const closed = new Promise(resolve => child.once('close', resolve));
      const browser = new AbortController();
      child.once('error', error => browser.abort(error));
      child.once('exit', (code, signal) => browser.abort(new Error(`Chromium exited (${code ?? signal})`)));
      const signal = AbortSignal.any([browser.signal, AbortSignal.timeout(45_000)]);
      let socket;
      try {
        socket = new WebSocket(await findTarget(profile, 'about:blank', signal));
        await once(socket, 'open', { signal });
        await command(socket, 100, 'Emulation.setDeviceMetricsOverride', {
          width:scenario.width, height:scenario.height, deviceScaleFactor:1, mobile:false,
        }, signal);
        await command(socket, 101, 'Emulation.setEmulatedMedia', {
          features:[{ name:'prefers-reduced-motion', value:scenario.reduced ? 'reduce' : 'no-preference' }],
        }, signal);
        await command(socket, 102, 'Page.bringToFront', {}, signal);
        await command(socket, 103, 'Page.navigate', { url:fixtureURL }, signal);
        const expression = `new Promise(resolve => { const observer = new MutationObserver(read); function read() {
          const value = document.getElementById('test-result')?.textContent;
          if (value) { observer.disconnect(); resolve(value); }
        } observer.observe(document, { subtree:true, childList:true, characterData:true }); read(); })`;
        let result;
        for (let id = 1; ; id++) {
          try { result = await evaluate(socket, id, expression, signal); break; }
          catch (error) { if (!error.message.includes('Execution context was destroyed')) throw error; }
        }
        assert.match(result, /^VISUAL_PASS:/, `Scenario ${scenario.width}x${scenario.height}: ${result}`);
        const measured = JSON.parse(result.slice('VISUAL_PASS:'.length));
        assert.equal(measured.reduced, scenario.reduced);
        assert.equal(measured.width, scenario.width, 'Chromium did not apply the requested viewport width');
        results.push(measured);
      } catch (error) {
        const dom = socket?.readyState === WebSocket.OPEN
          ? await evaluate(socket, 900, 'document.body.outerHTML.slice(-5000)', AbortSignal.timeout(2000)).catch(() => '') : '';
        throw new Error(`${error.message}\nDOM: ${dom}\nChromium log: ${logFile}`, { cause:error });
      } finally {
        socket?.close();
        child.kill();
        await closed;
        // Chrome may release its Network/Cookies handle after the browser
        // process has closed on Windows. Bound retries to that teardown only.
        await rm(directory, { recursive:true, force:true, maxRetries:10, retryDelay:100 });
      }
    }
    assert.ok(results[0].width > results[1].width + 200, 'Chromium did not apply distinct viewport sizes');
  } finally {
    await server.close();
    await rm(serverDirectory, { recursive:true, force:true });
  }
});
