'use strict';

const assert = require('node:assert/strict');
const { writeFileSync } = require('node:fs');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { app, clipboard, dialog, powerMonitor } = require('electron');
const { listFirstContactIntents, loadFirstContactIntent } = require('../electron/friends-first-contact-intent.cjs');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
const { FriendsRelaySelections } = require('../electron/friends-relay-selections.cjs');

async function queueThroughPawWindow({ sender, peerId, peerRoot, route, text, friendCode, resolveAdmission }) {
  const { profileId, deviceId: localDeviceId } = sender.local;
  const profile = app.getPath('userData');
  writeFileSync(path.join(profile, 'language.json'), '{"language":"ru"}');
  writeFileSync(path.join(profile, 'update-settings.json'), '{"enabled":false}');
  delete process.env.PAWTALK_DEV_URL;
  process.argv.push('--smoke', '--offscreen-smoke');

  const systemIdleState = powerMonitor.getSystemIdleState;
  powerMonitor.getSystemIdleState = () => 'active';
  const prompts = [];
  let answer = 0;
  let resolutions = 0;
  const showOriginal = dialog.showMessageBox;
  const readClipboard = clipboard.readText;
  const writeClipboard = clipboard.writeText;
  dialog.showMessageBox = async (_window, settings) => {
    prompts.push(settings);
    return { response: answer };
  };
  clipboard.readText = clipboard.writeText = () => assert.fail('User desktop clipboard must stay isolated');
  const ready = new Promise(resolve => app.once('browser-window-created', (_event, window) =>
    window.webContents.once('did-finish-load', () => resolve(window))));
  const histories = require('../electron/friends-history-service.cjs');
  const createHistory = histories.createFriendsHistoryService;
  let history;
  histories.createFriendsHistoryService = options => (history = createHistory(options));
  const main = require('../electron/main.cjs');
  main.configureDevelopmentFriendsMessaging({ firstContactRequests: {
    openWorker: () => null,
    resolveAdmission(args) { resolutions++; return resolveAdmission(args); },
  } });
  const window = await Promise.race([ready, delay(8_000).then(() => assert.fail('Paw Main window did not finish loading'))]);
  // The actual shipped preload and renderer are active. A deterministic
  // foreground signal and controlled dialog response are the UI QA inputs.
  window.isVisible = () => true;
  let focused = true;
  window.isFocused = () => focused;
  window.webContents.debugger.attach('1.3');
  await window.webContents.debugger.sendCommand('Emulation.setFocusEmulationEnabled', { enabled: true });
  window.emit('focus');
  const run = script => window.webContents.executeJavaScript(script);
  const deadline = Date.now() + 16_000;
  const button = name => `[...document.querySelectorAll('button')].find(el => el.textContent.trim()===${JSON.stringify(name)} && !el.disabled && el.getClientRects().length)`;
  const contains = text => `document.getElementById('root').innerText.includes(${JSON.stringify(text)})`;
  async function until(expression, label) {
    for (let then = Math.min(deadline, Date.now() + 4_000); Date.now() < then;) {
      if (await run(`Boolean(${expression})`)) return;
      await delay(35);
    }
    const buttons = await run(`[...document.querySelectorAll('button')].filter(e=>e.getClientRects().length)
      .map(e=>e.getAttribute('aria-label')||e.textContent.trim()).slice(0,20)`);
    throw new Error(label + ' ' + JSON.stringify(buttons));
  }
  async function click(name) {
    await until(button(name), 'Missing Paw action ' + name);
    await run(`(${button(name)}).click(); true`);
  }
  async function input(selector, type, value) {
    await until(`document.querySelector(${JSON.stringify(selector)})`, 'Missing field ' + selector);
    await run(`{
      const field = document.querySelector(${JSON.stringify(selector)});
      Object.getOwnPropertyDescriptor(${type}.prototype, 'value').set.call(field, ${JSON.stringify(value)});
      field.dispatchEvent(new Event('input',{bubbles:true}));
    }`);
  }
  function checkPrompt(number, title) {
    const prompt = prompts[number];
    assert.equal(prompt?.title, title);
    assert.equal(prompt.type, 'question');
    assert.equal(prompt.defaultId, 0);
    assert.equal(prompt.cancelId, 0);
    for (const exact of [peerId, route.origin, route.relayId, route.generationId, route.tlsFingerprint]) assert(prompt.detail.includes(exact));
    assert.equal(prompt.detail.includes(friendCode), false);
  }
  async function inspect() {
    return history.withRelaySelectionAccess(id => sender.devices.get(id), async ({ storage }) => ({
      intents: await listFirstContactIntents({ storage, localProfileId: profileId }),
      pair: await new FriendsPairStore({ storage, localProfileId: profileId }).readPair(profileId, peerId),
      selection: await new FriendsRelaySelections({ storage, localProfileId: profileId }).read({ localDeviceId, peerProfileId: peerId }),
    }));
  }
  const form = 'form.friends-contact-card-verification';
  const password = form + ' input[type=password]';
  async function preview() {
    await input(password, 'HTMLInputElement', friendCode);
    await click('Проверить код приглашения');
    await until(button('Подтвердить отправку запроса'), 'Paw did not show explicit first-contact confirmation');
    assert.equal(await run(`(document.querySelector(${JSON.stringify(password)})?.value ?? '') === ''`), true);
  }
  try {
    assert.deepEqual([app.isPackaged, window.webContents.getLastWebPreferences().sandbox,
      window.webContents.getLastWebPreferences().contextIsolation, window.webContents.getLastWebPreferences().nodeIntegration],
    [false, true, true, false]);
    assert.ok(history);
    const before = await inspect();
    assert.equal(before.pair, null);
    assert.deepEqual(before.intents, []);
    assert.equal(before.selection.route, null);
    await run(`localStorage.setItem('pawtalk.onboarding','complete'); localStorage.setItem('pawtalk.nickname','Paw QA');`);
    const loaded = new Promise(resolve => window.webContents.once('did-finish-load', resolve));
    window.reload();
    await loaded;
    assert.deepEqual(await run('Promise.all([document.hasFocus(), document.hidden, window.desktop.getFriendsSystemAccess()])'), [true, false, 'available']);
    await until(`document.querySelector('.member-home')`, 'Paw tab did not load');
    await run(`document.querySelector('.member-home').click(); true`);
    await until(`document.querySelector('.friends-nav-profile')`, 'Paw profile navigation did not load');
    await run(`document.querySelector('.friends-nav-profile').click(); true`);
    await click('Проверить карточку контакта');
    await input(form + ' textarea', 'HTMLTextAreaElement', text);
    await click('Проверить');
    await until(contains('Подпись карточки действительна.'), 'The signed peer card was not verified');
    assert.equal(await run(`[...document.querySelectorAll('input[readonly]')].some(e=>e.value === ${JSON.stringify(peerId)})`), true);
    assert.equal((await inspect()).pair, null);
    answer = 1;
    await click('Выбрать Relay');
    await until(contains('Выбор Relay сохранён.'), 'Selected route was not stored');
    checkPrompt(0, 'Выбрать Relay');
    assert.deepEqual((await inspect()).selection.route, route);
    await preview();
    answer = 0;
    await click('Подтвердить отправку запроса');
    await until(contains('Запрос в друзья отменён.'), 'Cancel did not return control to Paw');
    checkPrompt(1, 'Отправить запрос в друзья');
    assert.equal(resolutions, 0, 'Cancel must stop before the pinned capability lookup');
    const cancelled = await inspect();
    assert.equal(cancelled.pair, null);
    assert.deepEqual(cancelled.intents, []);
    await preview();
    answer = 1;
    await click('Подтвердить отправку запроса');
    await until(contains('Запрос в друзья добавлен в очередь.'), 'Paw did not confirm the protected first-contact queue');
    checkPrompt(2, 'Отправить запрос в друзья');
    assert.equal(resolutions, 1, 'Only the approved exact route may ask the Relay for device authority');
    const approved = await inspect();
    assert.equal(approved.intents.length, 1);
    assert.equal(approved.pair, null);
    const exactIntent = await history.withRelaySelectionAccess(id => sender.devices.get(id), ({ storage }) =>
      loadFirstContactIntent({ storage, localProfileId: profileId, requestId: approved.intents[0].requestId }));
    assert.equal(exactIntent.peerCard.profileRoot, peerRoot);
    return approved.intents[0].requestId;
  } finally {
    focused = false;
    window.emit('blur');
    await history.close();
    histories.createFriendsHistoryService = createHistory;
    powerMonitor.getSystemIdleState = systemIdleState;
    dialog.showMessageBox = showOriginal;
    clipboard.readText = readClipboard;
    clipboard.writeText = writeClipboard;
  }
}

module.exports = { queueThroughPawWindow };
