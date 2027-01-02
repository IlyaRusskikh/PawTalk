import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { on, once } from 'node:events';
import { closeSync, openSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { jpeg } from './fixtures/dm-attachment-preview.mjs';

const chromium = process.env.PAWTALK_CHROMIUM_EXE;
const appDirectory = fileURLToPath(new URL('../', import.meta.url));
const fixturePath = '/friends-conversation-test.html';

const fixture = `<!doctype html><html lang="ru"><head><meta charset="UTF-8"></head>
<body><nav id="paw-search-rail"></nav><div id="root"></div><output id="test-result"></output>
<script type="module">
import { createElement } from 'react';
import { flushSync } from 'react-dom';
import { createRoot } from 'react-dom/client';
import { FriendsInteractiveCard } from '/src/FriendsInteractiveCard.tsx';
import { FriendsContactCardVerifier } from '/src/FriendsContactCardDialog.tsx';
import { PollDialog } from '/src/PollDialog.tsx';
import { ChecklistDialog } from '/src/Checklist.tsx';
import { FriendsProfile, getFriendsProfileAccess } from '/src/FriendsProfile.tsx';
import { PawLockSettings } from '/src/PawLockSettings.tsx';
import { FriendsConversations } from '/src/FriendsConversations.tsx';
import { FriendsDeliveryDialog } from '/src/FriendsMessageDelivery.tsx';
import { FriendsDirectory } from '/src/FriendsDirectory.tsx';
import { FriendsRelayNodes } from '/src/FriendsRelayNodes.tsx';
import { FriendsDeviceLinkDialog } from '/src/FriendsDeviceLinkDialog.tsx';
import { FriendsNotificationDialog } from '/src/FriendsNotificationDialog.tsx';
import { initializeLanguage } from '/src/i18n.ts';
import { applyTheme, defaultTheme, themePresets } from '/src/theme.ts';
import '/src/home.css';
import '/src/style.css';
import '/src/interface.css';

const profileId = 'a'.repeat(64);
const peerId = 'b'.repeat(64);
const secondPeer = 'c'.repeat(64);
const shortId = id => /^[0-9a-f]{64}$/.test(id) ? id.slice(0, 8) + '…' + id.slice(-8) : id;
const listCursor = 'list-page-token';
const historyCursor = 'history-page-token';
const lists = [];
const reads = [];
const contacts = [];
const opens = [];
const resumes = [];
const requests = [];
const aliases = [];
const marks = [];
const favorites = [];
const draftSaves = [];
const searches = [];
const hiddenActions = [];
const removals = [];
const clipboardCopies = [];
const profileCopies = [];
let clipboardUnavailable = false;
const directoryListeners = new Set();
const initializations = [];
const listeners = new Set();
function deferred(queue, args) {
  return new Promise(resolve => queue.push({ args, resolve }));
}
window.desktop = {
  getLanguage: async () => 'ru',
  getFriendsIdentity: async () => ({ profileId }),
  createFriendsIdentity: () => { throw new Error('Unexpected profile creation'); },
  copyFriendsProfileId: async id => { profileCopies.push(id); },
  copyChatText() { throw new Error('Paw messages must use the foreground-bound clipboard bridge'); },
  copyFriendsMessageText: async text => {
    clipboardCopies.push(text);
    if (clipboardUnavailable) throw new Error('Clipboard unavailable');
  },
  listFriendsConversations: (...args) => deferred(lists,args),
  readFriendsHistory: (...args) => deferred(reads,args),
  initializeFriendsStorage: (...args) => deferred(initializations,args),
  onFriendsHistoryCleared(callback) {
    listeners.add(callback);
    return () => listeners.delete(callback);
  },
};
const labels = { open:'Личные диалоги', more:'Показать ещё', back:'Назад к диалогам',
  close:'Закрыть', retry:'Повторить', setup:'Создать хранилище' };
const profile = () => document.querySelector('.home-friends-profile');
const button = label => [...(profile()?.querySelectorAll('button') ?? [])]
  .find(element => {
    const text = (element.querySelector('.friends-directory-name') ?? element).textContent.trim();
    return (text === label || shortId(text) === label || text === shortId(label)) && !element.disabled
      && element.getAttribute('aria-disabled') !== 'true';
  });
const shown = text => (profile()?.textContent ?? '').includes(text);
const focusedStatus = text => [...(profile()?.querySelectorAll('p[role="status"][tabindex="-1"]') ?? [])]
  .some(element => element.textContent.includes(text) && document.activeElement === element);
const ready = (peers, nextCursor = null) => ({ status:'ready', peers, nextCursor });
const history = (id, text, nextCursor = null) => ({ status:'ready', nextCursor,
  items: [{ messageId:id.repeat(64), text, sequence:1 }] });
const delay = ms => new Promise(resolve => setTimeout(resolve,ms));
function check(condition, message) {
  if (!condition) throw new Error(message);
}
async function until(probe, message) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const value = probe();
    if (value) return value;
    await delay(20);
  }
  throw new Error(message);
}
async function click(label) {
  (await until(() => button(label), 'Missing button: ' + label)).click();
}
async function request(queue, index, args) {
  const pending = await until(() => queue[index], 'Missing request at ' + index);
  check(JSON.stringify(pending.args) === JSON.stringify(args), 'Unexpected request arguments at ' + index +
    ': got ' + JSON.stringify(pending.args) + ', expected ' + JSON.stringify(args));
  return pending;
}
async function openPeers(index, peers, cursor = null) {
  await click(labels.open);
  (await request(lists,index,[null])).resolve(ready(peers,cursor));
}
async function run() {
  await initializeLanguage();
  const root = createRoot(document.getElementById('root'));
  root.render(createElement(FriendsProfile, {
    ...getFriendsProfileAccess(), page: 'friends', onCreated() { throw new Error('Unexpected profile creation'); },
  }));
  await until(() => button(labels.open), 'Missing Friends entry');
  check(lists.length === 0 && reads.length === 0 && initializations.length === 0,
    'Home accessed secure history before selection');
  const persisted = JSON.stringify(Object.entries(localStorage));

  await openPeers(0,[peerId],listCursor);
  await click(labels.more);
  (await request(lists,1,[listCursor])).resolve(ready([secondPeer]));
  await until(() => button(shortId(peerId)) && button(shortId(secondPeer)), 'IDs or prior list page lost');
  check(button(shortId(peerId)).textContent.trim() === shortId(peerId) &&
    button(shortId(peerId)).title === peerId && button(shortId(peerId)).getAttribute('aria-label') === peerId,
  'Archive displayed a full ID or lost its exact accessible/copyable identity');
  await click(peerId);
  (await request(reads,0,[peerId,null])).resolve({ status:'busy' });
  await click(labels.retry);
  (await request(reads,1,[peerId,null])).resolve(history('d','Synthetic newest message',historyCursor));
  await until(() => shown('Synthetic newest message'), 'History did not mount');
  check(!profile().querySelector('.friends-message-remove'), 'Message removal was exposed without its bridge');
  await click(labels.more);
  (await request(reads,2,[peerId,historyCursor])).resolve(history('e','Synthetic older message'));
  await until(() => shown('Synthetic older message') && shown('Synthetic newest message'), 'History paging lost messages');
  await click(labels.back);
  (await request(lists,2,[null])).resolve(ready([peerId]));
  await until(() => button(shortId(peerId)) && !shown('Synthetic newest message'), 'Back did not return to private list');

  await click(peerId);
  (await request(reads,3,[peerId,null])).resolve(history('f','Synthetic visible before IPC clear'));
  await until(() => shown('Synthetic visible before IPC clear'), 'Fixture did not mount sensitive text');
  check(listeners.size === 1, 'Missing or duplicate history invalidation subscription');
  for (const listener of listeners) listener();
  await until(() => button(labels.open) && !shown('Synthetic visible before IPC clear'), 'IPC clear retained private text');

  for (const [index, trigger] of [
    [4,() => window.dispatchEvent(new Event('blur'))],
    [5,() => {
      Object.defineProperty(document,'visibilityState',{ configurable:true, value:'hidden' });
      Object.defineProperty(document,'hidden',{ configurable:true, value:true });
      document.dispatchEvent(new Event('visibilitychange'));
    }],
  ]) {
    await openPeers(index-1,[secondPeer]);
    await click(secondPeer);
    const pending = await request(reads,index,[secondPeer,null]);
    trigger();
    await until(() => button(labels.open), 'Local clear did not close private history');
    pending.resolve(history('f','Synthetic stale response'));
    await delay(50);
    check(!shown('Synthetic stale response'), 'Stale response appeared after local clear');
    delete document.visibilityState;
    delete document.hidden;
  }

  await openPeers(5,[peerId]);
  await click(peerId);
  const closedRead = await request(reads,6,[peerId,null]);
  await click(labels.close);
  await until(() => button(labels.open) === document.activeElement && !shown(shortId(peerId)) && !shown(peerId), 'Close retained the view or lost entry focus');
  closedRead.resolve(history('f','Synthetic late closed response'));
  await delay(50);
  check(!shown('Synthetic late closed response') && button(labels.open)?.getAttribute('aria-expanded') === 'false',
    'Late reply reopened the closed view');

  await openPeers(6,[peerId]);
  await click(peerId);
  (await request(reads,7,[peerId,null])).resolve(history('d','Synthetic text before terminal failure',historyCursor));
  await until(() => shown('Synthetic text before terminal failure'), 'Missing previously visible history before failure');
  await click(labels.more);
  (await request(reads,8,[peerId,historyCursor])).resolve({ status:'unavailable' });
  await until(() => shown('Локальная история недоступна.') && !shown('Synthetic text before terminal failure')
    && !shown(shortId(peerId)) && !shown(peerId), 'Terminal failure retained private data or lacked status');
  check(!shown(labels.setup) && initializations.length === 0, 'Generic unavailable offered or started storage setup');
  await click(labels.retry);
  (await request(lists,7,[null])).resolve(ready([]));
  await until(() => shown('Сохранённых входящих сообщений пока нет.'), 'Retry did not restart the first list page');

  await click(labels.close);
  await click(labels.open);
  (await request(lists,8,[null])).resolve({ status:'storage-uninitialized' });
  await until(() => button(labels.setup), 'Missing explicit storage setup');
  check(initializations.length === 0, 'Uninitialized storage led to automatic creation');
  await click(labels.setup);
  const setup = await request(initializations,0,[]);
  check(lists.length === 9, 'The list reloaded before storage setup finished');
  setup.resolve({ status:'initialized' });
  (await request(lists,9,[null])).resolve(ready([secondPeer]));
  await until(() => button(shortId(secondPeer)) && !shown(labels.setup), 'Successful setup did not load the list');

  await click(labels.close);
  await click(labels.open);
  (await request(lists,10,[null])).resolve({ status:'storage-uninitialized' });
  await click(labels.setup);
  const clearedSetup = await request(initializations,1,[]);
  for (const listener of listeners) listener();
  await until(() => button(labels.open)?.getAttribute('aria-expanded') === 'false', 'IPC clear retained setup');
  clearedSetup.resolve({ status:'initialized' });
  await delay(50);
  check(lists.length === 11 && initializations.length === 2 && !shown(shortId(secondPeer)) && !shown(secondPeer) && !shown(labels.setup)
    && button(labels.open)?.getAttribute('aria-expanded') === 'false', 'Late setup completion reloaded or reopened history');
  window.desktop.listFriendsContacts = () => { throw new Error('Unexpected contact list'); };
  window.desktop.listFriendsRequests = cursor => deferred(requests, [cursor]);
  root.render(createElement(FriendsProfile, {
    ...getFriendsProfileAccess(), page: 'requests', onCreated() { throw new Error('Unexpected profile creation'); },
  }));
  (await request(requests, 0, [null])).resolve({ status: 'ready', rows: [], nextCursor: 'directory-next' });
  await click(labels.more);
  const expiry = Date.now() + 400;
  (await request(requests, 1, ['directory-next'])).resolve({
    status: 'ready', rows: [{ peerId, alias: 'Private request injection', unread: 3,
      direction: 'incoming', expiresAtMs: expiry }],
    nextCursor: null,
  });
  await until(() => shown(peerId) && shown('Входящий запрос'), 'Pending request did not appear');
  check(!shown('Private request injection') && !button('Изменить псевдоним'), 'Requests revealed a private alias');
  check(!profile()?.querySelector('.friends-directory-unread'), 'Requests revealed a private unread count');
  await until(() => !shown(peerId) && !shown(shortId(peerId)) && shown('Активных запросов пока нет.'), 'Expired request stayed visible');
  window.dispatchEvent(new Event('blur'));
  await click('Обновить список');
  const late = await request(requests, 2, [null]);
  for (const listener of listeners) listener();
  late.resolve({
    status: 'ready', rows: [{ peerId: secondPeer, direction: 'outgoing', expiresAtMs: Date.now() + 60_000 }], nextCursor: null,
  });
  await until(() => button('Обновить список'), 'Directory invalidation did not clear the view');
  check(!shown(secondPeer) && !shown(shortId(secondPeer)), 'An invalidated directory response appeared');

  window.desktop.listFriendsContacts = (...args) => deferred(contacts, args);
  window.desktop.openFriendsConversation = (...args) => deferred(opens, args);
  window.desktop.resumeFriendsConversation = (...args) => deferred(resumes, args);
  function showPage(page, options = {}) {
    root.render(createElement(FriendsProfile, {
      ...getFriendsProfileAccess(), page, railSearchHost: document.getElementById('paw-search-rail'),
      onOpenFriends: () => showPage('friends'),
      onOpenRelayNodes: () => showPage('relay-nodes'), onLeaveRelayNodes: () => showPage('friends'),
      onCreated() { throw new Error('Unexpected profile creation'); },
      ...options,
    }));
  }
  const directoryPage = peer => ({ status:'ready', rows:[{ peerId:peer }], nextCursor:null });
  showPage('friends');
  const initialResume = await request(resumes, 0, []);
  check(contacts.length === 0, 'Directory read competed with resume');
  initialResume.resolve({ status:'none' });
  (await request(contacts, 0, [null])).resolve({ status:'ready',
    rows:[{ peerId }, { peerId:secondPeer, alias:'Second contact' }], nextCursor:null });
  const firstRow = await until(() => button(shortId(peerId)), 'Missing first conversation');
  const secondRow = await until(() => button('Second contact'), 'Missing another conversation');
  const navigation = (row, key, options = {}) => row.dispatchEvent(new KeyboardEvent('keydown', {
    key, bubbles:true, cancelable:true, ...options,
  }));
  firstRow.focus();
  check(!navigation(firstRow, 'ArrowDown') && document.activeElement === secondRow, 'Down did not focus the next conversation');
  check(!navigation(secondRow, 'ArrowUp') && document.activeElement === firstRow, 'Up did not focus the previous conversation');
  check(!navigation(firstRow, 'End') && document.activeElement === secondRow, 'End did not focus the final loaded conversation');
  check(navigation(secondRow, 'Home', { ctrlKey:true }) && document.activeElement === secondRow, 'List intercepted a modified shortcut');
  check(!navigation(secondRow, 'Home') && document.activeElement === firstRow, 'Home did not focus the first conversation');
  check(opens.length === 0 && contacts.length === 1, 'Arrow navigation opened a conversation or read extra data');
  firstRow.click();
  (await request(opens, 0, [peerId, null])).resolve({ status:'ready', peerId, nextCursor:null, items:[] });
  await until(() => shown('Сохранённых входящих сообщений пока нет.') && button('Друзья'),
    'Confirmed contact did not open empty protected history');
  check(document.activeElement?.querySelector('bdi')?.textContent === shortId(peerId) && !button(labels.open),
    'Conversation did not receive heading focus or left the archive button visible');
  await click('Друзья');
  (await request(contacts, 1, [null])).resolve(directoryPage(peerId));
  await until(() => button(shortId(peerId)) && !shown('Входящие сообщения'), 'Back did not restore the Friends list');
  check(resumes.length === 1, 'Returning to the list unexpectedly resumed history');

  showPage('profile');
  await until(() => shown('Личный профиль PawTalk'), 'Profile navigation did not leave Friends');
  const ownShort = await until(() => profile().querySelector('code[title="' + profileId + '"]'),
    'Own profile did not show a short ID with the exact full identity');
  const ownFull = profile().querySelector('details input[readonly]');
  check(ownShort.textContent === shortId(profileId) &&
    ownFull?.value === profileId && !ownFull.closest('details').open,
  'Own profile shortened or hid the canonical copy value incorrectly');
  await click('Скопировать ID профиля');
  await until(() => profileCopies.length === 1 && profileCopies[0] === profileId,
    'Copying the shortened own ID lost the full cryptographic ID');
  ownFull.closest('details').querySelector('summary').click();
  check(ownFull.closest('details').open && ownFull.value === profileId,
    'Keyboard-accessible full ID disclosure did not reveal the canonical value');
  const ownDeviceReads = [], ownDeviceRevokes = [], ownDevicePublications = [], ownDeviceChecks = [], ownDeviceRenewals = [];
  const rosterTransferIssues = [], rosterTransferAccepts = [], deviceNameEdits = [];
  const ownRelayChoices = [], ownRelayActions = [];
  window.desktop.listFriendsOwnDevices = (...args) => deferred(ownDeviceReads, args);
  window.desktop.renameFriendsOwnDevice = (...args) => deferred(deviceNameEdits, args);
  window.desktop.revokeFriendsOwnDevice = (...args) => deferred(ownDeviceRevokes, args);
  window.desktop.publishFriendsOwnRoster = (...args) => deferred(ownDevicePublications, args);
  window.desktop.refreshFriendsOwnRoster = (...args) => deferred(ownDeviceChecks, args);
  window.desktop.renewFriendsOwnRoster = (...args) => deferred(ownDeviceRenewals, args);
  window.desktop.issueFriendsRosterTransfer = (...args) => deferred(rosterTransferIssues, args);
  window.desktop.acceptFriendsRosterTransfer = (...args) => deferred(rosterTransferAccepts, args);
  window.desktop.listFriendsOwnDeviceRelays = (...args) => deferred(ownRelayChoices, args);
  window.desktop.applyFriendsOwnDeviceRelay = (...args) => deferred(ownRelayActions, args);
  showPage('profile');
  await click('Мои устройства Paw');
  const rosterDialog = await until(() => document.querySelector('dialog.friends-device-roster'), 'Own-device list did not open');
  const selfDevice = '1'.repeat(64);
  const linkedDevice = '2'.repeat(64);
  const deviceRoster = { status:'ready', expiresAtMs: Date.now() + 30000, rosterHead:'4'.repeat(64), canRevoke:true,
    devices:[{ deviceId:selfDevice, current:true }, { deviceId:linkedDevice, current:false }] };
  (await request(ownDeviceReads, 0, [profileId])).resolve(deviceRoster);
  await until(() => rosterDialog.textContent.includes(linkedDevice), 'Checked linked device was missing');
  check(rosterDialog.textContent.includes(selfDevice) && rosterDialog.textContent.includes('Это устройство'),
    'Local device is not recognizable or the linked device lost its exact ID');
  check(rosterDialog.querySelectorAll('button[aria-label^="Relay для синхронизации устройства"]').length === 1,
    'Only the other verified device should expose its Relay preference');
  await click('Relay для синхронизации устройства');
  const routeChoice = { origin: 'https://chosen-relay.example', relayId: '5'.repeat(64), generationId: '6'.repeat(64), tlsFingerprint: '7'.repeat(64) };
  const ownRelayPage = { status:'ready', choices:[{ token:'choice-one', route:routeChoice, selected:false }],
    clearToken:null, nextCursor:null, selected:null, phase:'off' };
  const relayScope = [profileId, linkedDevice, deviceRoster.rosterHead];
  (await request(ownRelayChoices, 0, [...relayScope, null])).resolve({ ...ownRelayPage, nextCursor:'next-own-relay' });
  await click('Следующая страница Relay');
  (await request(ownRelayChoices, 1, [...relayScope, 'next-own-relay'])).resolve({ ...ownRelayPage, choices:[] });
  await until(() => shown('На этой странице нет Relay с действующим допуском.') && !button('Выбрать Relay'),
    'An empty next page retained options with expired tokens or claimed the list was empty');
  await click('К началу списка Relay');
  (await request(ownRelayChoices, 2, [...relayScope, null])).resolve(ownRelayPage);
  const chooseOwnRelay = await until(() => button('Выбрать Relay'), 'Own-device Relay choice did not appear');
  chooseOwnRelay.focus();
  chooseOwnRelay.click();
  const selectingRelay = await request(ownRelayActions, 0, ['choice-one']);
  for (const listener of listeners) listener();
  await until(() => {
    const body = rosterDialog.querySelector('.friends-device-roster-body');
    return shown('Проверяем выбор Relay…') && body?.hidden && getComputedStyle(body).display === 'none';
  }, 'Own-device data stayed visible during native Relay confirmation');
  selectingRelay.resolve({ status:'selected' });
  (await request(ownRelayChoices, 3, [...relayScope, null])).resolve({ ...ownRelayPage,
    phase:'awaiting-permission', selected:routeChoice, choices:[{ ...ownRelayPage.choices[0], selected:true }], clearToken:'clear-one' });
  await until(() => shown('Ожидаем разрешения на синхронизацию между устройствами.'), 'Selected route hid the pending permission state');
  await until(() => document.activeElement === rosterDialog.querySelector('section[aria-label="Relay для синхронизации устройства"]'),
    'Native Relay confirmation lost keyboard focus');
  await click('Убрать выбранный Relay');
  (await request(ownRelayActions, 1, ['clear-one'])).resolve({ status:'cleared' });
  (await request(ownRelayChoices, 4, [...relayScope, null])).resolve(ownRelayPage);
  await until(() => shown('Relay для этого устройства не выбран.'), 'Clearing the route did not refresh the protected preference');
  const relayPanel = rosterDialog.querySelector('section[aria-label="Relay для синхронизации устройства"]');
  [...relayPanel.querySelectorAll('button')].find(item => item.textContent.trim() === 'Закрыть').click();
  await until(() => !relayPanel.isConnected && document.activeElement === button('Relay для синхронизации устройства'),
    'Closing the Relay panel did not restore focus to the linked device');
  rosterDialog.dispatchEvent(new Event('cancel', { cancelable:true }));
  await until(() => !document.querySelector('dialog.friends-device-roster') && document.activeElement === button('Мои устройства Paw'),
    'Closing the device list did not restore focus');
  await click('Мои устройства Paw');
  const lateRoster = await request(ownDeviceReads, 1, [profileId]);
  window.dispatchEvent(new Event('blur'));
  lateRoster.resolve(deviceRoster);
  await until(() => !document.querySelector('dialog.friends-device-roster') && !shown(shortId(linkedDevice)) && !shown(linkedDevice), 'Privacy loss left the device roster visible');
  await click('Мои устройства Paw');
  (await request(ownDeviceReads, 2, [profileId])).resolve(deviceRoster);
  const revokeButton = await until(() => button('Отозвать устройство'), 'Device revoke action did not appear');
  check(revokeButton.getAttribute('aria-label').includes(linkedDevice), 'Revoke button could target this device');
  revokeButton.focus();
  revokeButton.click();
  const revoking = await request(ownDeviceRevokes, 0, [profileId, linkedDevice, deviceRoster.rosterHead]);
  for (const listener of listeners) listener();
  await until(() => shown('Ожидаем подтверждения отзыва…'), 'Roster stayed visible during native revocation confirmation');
  check(!shown(shortId(linkedDevice)) && !shown(linkedDevice), 'Device ID remained visible during native confirmation');
  revoking.resolve({ status:'revoked' });
  (await request(ownDeviceReads, 3, [profileId])).resolve({ ...deviceRoster, rosterHead:'5'.repeat(64),
    devices:[{ deviceId:selfDevice, current:true }] });
  await until(() => shown('Устройство отозвано в локальном реестре Paw.') && !button('Отозвать устройство'),
    'Verified roster was not refreshed after local revocation');
  check(focusedStatus('Устройство отозвано в локальном реестре Paw.'),
    'Device revocation left keyboard focus on a removed action');
  await click('Обновить реестр на моих Relay');
  (await request(ownDevicePublications, 0, [profileId, '5'.repeat(64)])).resolve({
    status:'checked', accepted:2, pending:1, quarantined:1,
  });
  await until(() => shown('Подтвердили реестр: 2. Ожидают обновления: 1. В карантине: 1.'), 'Publication was not reported by outcome');
  await click('Проверить реестр на моих Relay');
  (await request(ownDeviceChecks, 0, [profileId])).resolve({ status:'updated' });
  (await request(ownDeviceReads, 4, [profileId])).resolve({ ...deviceRoster, rosterHead:'6'.repeat(64), canRevoke:false });
  await until(() => shown('Получена более свежая подписанная ревизия.') && !button('Обновить реестр на моих Relay'),
    'A retained device did not load the new writer roster');
  document.querySelector('dialog.friends-device-roster').dispatchEvent(new Event('cancel', { cancelable:true }));
  await until(() => !document.querySelector('dialog.friends-device-roster'), 'Roster did not close after revocation');

  const writableRoster = { ...deviceRoster, transfer:{ canIssue:true, canAccept:false, fenced:false, retryTargetDeviceId:null } };
  const fencedRoster = { ...deviceRoster, canRevoke:false, devices:[...deviceRoster.devices, { deviceId:'3'.repeat(64), current:false }],
    transfer:{ canIssue:false, canAccept:false, fenced:true, retryTargetDeviceId:linkedDevice } };
  const readerRoster = { ...deviceRoster, canRevoke:false, transfer:{ canIssue:false, canAccept:true, fenced:false, retryTargetDeviceId:null } };
  const transferResult = { status:'issued', code:'pawtalk-friends-writer-transfer-v1.signed-fixture',
    fingerprint:'a'.repeat(64), expiresAtMs:Date.now() + 30000 };
  const transferDialog = () => document.querySelector('dialog.friends-device-roster');
  await click('Мои устройства Paw');
  (await request(ownDeviceReads, 5, [profileId])).resolve(writableRoster);
  await click('Передать право обновлять реестр');
  const lateTransfer = await request(rosterTransferIssues, 0, [profileId, linkedDevice, deviceRoster.rosterHead]);
  for (const listener of listeners) listener();
  await until(() => shown('Ожидаем подтверждения передачи…') && !shown(shortId(linkedDevice)) && !shown(linkedDevice), 'Transfer exposed roster during native confirmation');
  transferDialog().dispatchEvent(new Event('cancel', { cancelable:true }));
  lateTransfer.resolve(transferResult);
  await until(() => !transferDialog(), 'Late handoff response reopened a dismissed dialog');

  await click('Мои устройства Paw');
  (await request(ownDeviceReads, 6, [profileId])).resolve(fencedRoster);
  const showAgain = await until(() => button('Повторно показать код передачи'), 'Fenced writer cannot reopen its transfer code');
  check(showAgain.getAttribute('aria-label').includes(linkedDevice) && !button('Отозвать устройство') &&
    !button('Обновить реестр на моих Relay') &&
    [...transferDialog().querySelectorAll('button')].filter(item => item.textContent.trim() === 'Повторно показать код передачи').length === 1,
    'Fenced writer exposed another transfer or a superseded author action');
  showAgain.focus();
  showAgain.click();
  (await request(rosterTransferIssues, 1, [profileId, linkedDevice, deviceRoster.rosterHead])).resolve({
    ...transferResult, expiresAtMs:Date.now() + 1000,
  });
  (await request(ownDeviceReads, 7, [profileId])).resolve(fencedRoster);
  const transferOutput = await until(() => transferDialog()?.querySelector('textarea[readonly]'), 'Transfer code was not shown');
  check(document.activeElement === transferOutput, 'Issued transfer code did not receive keyboard focus');
  check(transferOutput.value === transferResult.code && [...transferDialog().querySelectorAll('textarea[readonly]')][1].value
    .replace(/ /g, '') === transferResult.fingerprint, 'Issued code and exact fingerprint did not render together');
  await until(() => shown('Срок действия кода передачи реестра истёк.') &&
    !transferDialog()?.querySelector('textarea[readonly]') && !!button('Повторно показать код передачи'),
    'Expiry left the transfer code visible or removed the fenced writer recovery action');
  check(focusedStatus('Срок действия кода передачи реестра истёк.'),
    'Expired transfer code left focus on a removed secret field');
  window.dispatchEvent(new Event('blur'));
  await until(() => !transferDialog() && !document.querySelector('textarea[readonly]'), 'Blur left the transfer code visible');

  await click('Мои устройства Paw');
  (await request(ownDeviceReads, 8, [profileId])).resolve(readerRoster);
  const transferInput = await until(() => transferDialog()?.querySelector('textarea:not([readonly])'), 'Linked reader cannot enter a transfer code');
  Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(transferInput, transferResult.code);
  transferInput.dispatchEvent(new Event('input', { bubbles:true }));
  transferInput.focus();
  await click('Проверить код передачи');
  (await request(rosterTransferAccepts, 0, [profileId, transferResult.code])).resolve({ status:'cancelled' });
  await until(() => transferDialog()?.querySelector('textarea:not([readonly])')?.value === transferResult.code && button('Проверить код передачи'),
    'Cancelling native confirmation discarded the pasted transfer code');
  check(document.activeElement === transferDialog()?.querySelector('textarea:not([readonly])'),
    'Cancelled writer transfer did not return focus to the entered code');
  await click('Проверить код передачи');
  (await request(rosterTransferAccepts, 1, [profileId, transferResult.code])).resolve({ status:'accepted' });
  (await request(ownDeviceReads, 9, [profileId])).resolve({ ...deviceRoster, rosterHead:'7'.repeat(64),
    transfer:{ canIssue:false, canAccept:false, fenced:false, retryTargetDeviceId:null } });
  await until(() => shown('Это устройство теперь может обновлять реестр Paw.') && button('Отозвать устройство'),
    'Accepted authority did not expose current author actions');
  check(focusedStatus('Это устройство теперь может обновлять реестр Paw.'),
    'Accepted writer transfer left keyboard focus on a removed action');
  transferDialog().dispatchEvent(new Event('cancel', { cancelable:true }));
  await until(() => !transferDialog(), 'Transfer roster did not close');

  const namesRoster = { ...deviceRoster, devices:[
    { deviceId:selfDevice, current:true, name:'Desktop QA', activity:'foreground-local' },
    { deviceId:linkedDevice, current:false, name:'Travel Paw', activity:'unknown' },
  ] };
  const renameLabel = 'Изменить имя устройства ' + linkedDevice;
  const renameAction = () => [...(transferDialog()?.querySelectorAll('button') ?? [])]
    .find(element => element.getAttribute('aria-label') === renameLabel && !element.disabled);
  async function enterName(name) {
    (await until(renameAction, 'Exact linked-device rename action did not appear')).click();
    const field = await until(() => transferDialog()?.querySelector('input[type=text]'), 'Device name input did not open');
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, name);
    field.dispatchEvent(new Event('input', { bubbles:true }));
    await click('Сохранить');
  }
  await click('Мои устройства Paw');
  (await request(ownDeviceReads, 10, [profileId])).resolve(namesRoster);
  await until(() => shown('Travel Paw') && shown('Имена устройств видны только на этом компьютере.'), 'Private names did not render');
  const renderedRow = deviceId => [...transferDialog().querySelectorAll('li')].find(item => item.textContent.includes(deviceId)).textContent;
  check(renderedRow(selfDevice).includes('Paw открыт на этом устройстве') && renderedRow(linkedDevice).includes('Активность неизвестна') &&
    !renderedRow(linkedDevice).includes('Paw открыт на этом устройстве'), 'Remote activity was inferred from roster membership');
  await enterName('Hotel laptop');
  (await request(deviceNameEdits, 0, [profileId, linkedDevice, namesRoster.rosterHead, 'Hotel laptop'])).resolve({ status:'invalid' });
  await until(() => shown('Проверьте имя устройства.'), 'Invalid device name was not announced');
  check(document.activeElement === transferDialog()?.querySelector('input[type=text]'),
    'Invalid device name did not return keyboard focus to the editable field');
  await click('Сохранить');
  (await request(deviceNameEdits, 1, [profileId, linkedDevice, namesRoster.rosterHead, 'Hotel laptop'])).resolve({ status:'saved' });
  (await request(ownDeviceReads, 11, [profileId])).resolve({ ...namesRoster, devices:[namesRoster.devices[0],
    { ...namesRoster.devices[1], name:'Hotel laptop' }] });
  await until(() => shown('Hotel laptop') && !shown('Travel Paw'), 'Saved private name was not reread');
  check(document.activeElement === renameAction(), 'Saving a device name did not restore its edit action');
  await enterName('Dismissed name');
  const lateName = await request(deviceNameEdits, 2, [profileId, linkedDevice, namesRoster.rosterHead, 'Dismissed name']);
  window.dispatchEvent(new Event('blur'));
  lateName.resolve({ status:'saved' });
  await until(() => !transferDialog() && !shown('Hotel laptop') && !shown('Dismissed name'), 'Blur left a private device name or late reply visible');
  await click('Мои устройства Paw');
  (await request(ownDeviceReads, 12, [profileId])).resolve(namesRoster);
  await until(renameAction, 'Linked-device rename action did not return after reopening roster');
  await enterName('Disappeared device');
  (await request(deviceNameEdits, 3, [profileId, linkedDevice, namesRoster.rosterHead, 'Disappeared device'])).resolve({ status:'saved' });
  const removedDeviceRead = await request(ownDeviceReads, 13, [profileId]);
  check(!renameAction(), 'Rename success retained the stale device action while the fresh roster was pending');
  removedDeviceRead.resolve({ ...namesRoster, devices:[namesRoster.devices[0]] });
  const refreshedDeviceList = await until(() => transferDialog()?.querySelector('ul[aria-label="Мои устройства Paw"]') &&
    !shown('Travel Paw') && !shown('Disappeared device') && !renameAction() && transferDialog().querySelector('ul[aria-label="Мои устройства Paw"]'),
    'Fresh roster did not remove the renamed device');
  check(document.activeElement === refreshedDeviceList,
    'Rename success did not move focus to the refreshed list after its target disappeared');
  transferDialog().dispatchEvent(new Event('cancel', { cancelable:true }));
  await until(() => !transferDialog(), 'Removed-device roster did not close');

  await click('Мои устройства Paw');
  (await request(ownDeviceReads, 14, [profileId])).resolve(namesRoster);
  const cancelledRevokeAction = await until(() => button('Отозвать устройство'), 'Revoke cancellation action did not appear');
  cancelledRevokeAction.focus();
  cancelledRevokeAction.click();
  (await request(ownDeviceRevokes, 1, [profileId, linkedDevice, namesRoster.rosterHead])).resolve({ status:'cancelled' });
  const cancelledRevokeRefresh = await request(ownDeviceReads, 15, [profileId]);
  check(focusedStatus('Загружаем список устройств…'),
    'Cancelled revoke left focus detached while the fresh roster was pending');
  cancelledRevokeRefresh.resolve({ ...namesRoster, devices:[namesRoster.devices[0]] });
  const cancelledRevokeList = await until(() => transferDialog()?.querySelector('ul[aria-label="Мои устройства Paw"]') &&
    !button('Отозвать устройство') && transferDialog().querySelector('ul[aria-label="Мои устройства Paw"]'),
    'Cancelled revoke did not load the changed roster');
  check(document.activeElement === cancelledRevokeList,
    'Cancelled revoke did not focus the refreshed list when its action disappeared');
  transferDialog().dispatchEvent(new Event('cancel', { cancelable:true }));
  await until(() => !transferDialog(), 'Cancelled-revoke roster did not close');

  await click('Мои устройства Paw');
  (await request(ownDeviceReads, 16, [profileId])).resolve(writableRoster);
  await click('Передать право обновлять реестр');
  (await request(rosterTransferIssues, 2, [profileId, linkedDevice, writableRoster.rosterHead])).resolve(transferResult);
  const unavailableTransferRefresh = await request(ownDeviceReads, 17, [profileId]);
  check(focusedStatus('Загружаем список устройств…') && !transferDialog()?.querySelector('textarea[readonly]'),
    'Issued transfer code appeared against a stale roster or left focus detached during refresh');
  unavailableTransferRefresh.resolve({ status:'unavailable' });
  await until(() => shown('Реестр устройств Paw недоступен.'), 'Invalid transfer refresh did not show roster error');
  check(focusedStatus('Реестр устройств Paw недоступен.') && !transferDialog()?.querySelector('textarea[readonly]'),
    'Invalid transfer refresh left the code visible or focus outside the current status');
  transferDialog().dispatchEvent(new Event('cancel', { cancelable:true }));
  await until(() => !transferDialog(), 'Unavailable-transfer roster did not close');

  await click('Мои устройства Paw');
  const expiringRelayRoster = { ...deviceRoster, rosterHead:'8'.repeat(64), expiresAtMs:Date.now() + 1000 };
  (await request(ownDeviceReads, 18, [profileId])).resolve(expiringRelayRoster);
  await click('Relay для синхронизации устройства');
  (await request(ownRelayChoices, 5, [profileId, linkedDevice, expiringRelayRoster.rosterHead, null])).resolve(ownRelayPage);
  const expiryRelayChoice = await until(() => button('Выбрать Relay'), 'Expiring roster did not show Relay choice');
  expiryRelayChoice.focus();
  expiryRelayChoice.click();
  const expiryRelayApply = await request(ownRelayActions, 2, ['choice-one']);
  await until(() => transferDialog()?.querySelector('.friends-device-roster-body')?.hidden &&
    transferDialog()?.textContent.includes('Срок действия реестра устройств истёк.'),
    'Roster expiry did not occur during the pending Relay choice');
  check(!focusedStatus('Срок действия реестра устройств истёк.'),
    'Roster expiry focused a status hidden behind native Relay confirmation');
  expiryRelayApply.resolve({ status:'selected' });
  await until(() => !transferDialog()?.querySelector('.friends-device-roster-body')?.hidden &&
    focusedStatus('Срок действия реестра устройств истёк.'),
    'Roster expiry did not restore focus to visible status after Relay confirmation');
  transferDialog().dispatchEvent(new Event('cancel', { cancelable:true }));
  await until(() => !transferDialog(), 'Expired Relay-choice roster did not close');
  await click('Мои устройства Paw');
  (await request(ownDeviceReads, 19, [profileId])).resolve({ ...deviceRoster, rosterHead:'9'.repeat(64), canRenew:true });
  await click('Продлить срок реестра устройств');
  (await request(ownDeviceRenewals, 0, [profileId, '9'.repeat(64)])).resolve({
    status:'renewed-pending', rosterHead:'a'.repeat(64),
  });
  (await request(ownDeviceReads, 20, [profileId])).resolve({ ...deviceRoster, rosterHead:'a'.repeat(64), canRenew:true });
  await until(() => shown('Реестр продлён. Повторите публикацию на недоступных Relay.') &&
    button('Обновить реестр на моих Relay'), 'Renewed roster did not expose a publication retry');
  transferDialog().dispatchEvent(new Event('cancel', { cancelable:true }));
  await until(() => !transferDialog(), 'Renewed roster did not close');
  delete window.desktop.listFriendsOwnDevices;
  delete window.desktop.renameFriendsOwnDevice;
  delete window.desktop.revokeFriendsOwnDevice;
  delete window.desktop.publishFriendsOwnRoster;
  delete window.desktop.refreshFriendsOwnRoster;
  delete window.desktop.renewFriendsOwnRoster;
  delete window.desktop.issueFriendsRosterTransfer;
  delete window.desktop.acceptFriendsRosterTransfer;
  const deviceLinks = [];
  window.desktop.linkFriendsDevice = (...args) => deferred(deviceLinks, args);
  showPage('profile');
  await click('Добавить устройство Paw');
  await click('Создать приглашение на устройство');
  const codeExpiry = Date.now() + 60_000;
  (await request(deviceLinks, 0, ['issue', profileId])).resolve({
    status:'invitation', code:'signed-device-invitation', expiresAtMs:codeExpiry,
  });
  const linkDialog = () => document.querySelector('dialog.friends-device-link');
  const responseCode = await until(() => linkDialog()?.querySelector('textarea:not([readonly])'), 'Device response field did not open');
  check(linkDialog().querySelector('textarea[readonly]').value === 'signed-device-invitation', 'Signed invitation was missing');
  Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(responseCode, 'signed-device-response');
  responseCode.dispatchEvent(new Event('input', { bubbles:true }));
  const approveLink = await until(() => button('Проверить код ответа'), 'Device approval action did not appear');
  approveLink.focus();
  approveLink.click();
  const approvingDevice = await request(deviceLinks, 1, ['approve', profileId, 'signed-device-invitation', 'signed-device-response']);
  for (const listener of listeners) listener();
  await until(() => shown('Ожидаем подтверждения привязки…') && !linkDialog()?.querySelector('textarea'),
    'Device link codes remained visible during native confirmation');
  approvingDevice.resolve({ status:'approved', code:'signed-device-result', expiresAtMs:codeExpiry });
  await until(() => linkDialog()?.querySelector('textarea[readonly]')?.value === 'signed-device-result', 'Device confirmation did not survive the native prompt');
  await until(() => document.activeElement === linkDialog()?.querySelector('.form-fields[tabindex="-1"]'),
    'Native link confirmation lost keyboard focus');
  const openLink = button('Добавить устройство Paw');
  linkDialog().dispatchEvent(new Event('cancel', { cancelable:true }));
  await until(() => !linkDialog() && document.activeElement === openLink, 'Closing device linking did not restore focus');
  await click('Добавить устройство Paw');
  await click('Создать приглашение на устройство');
  (await request(deviceLinks, 2, ['issue', profileId])).resolve({
    status:'invitation', code:'expires-before-approval', expiresAtMs:Date.now() + 550,
  });
  await until(() => linkDialog()?.querySelector('textarea[readonly]')?.value === 'expires-before-approval', 'Invitation never appeared');
  await until(() => shown('Срок действия кода привязки истёк.') && !linkDialog()?.querySelector('textarea') &&
    button('Создать приглашение на устройство'), 'An expired invitation remained copyable or blocked a new invitation');
  await click('Создать приглашение на устройство');
  (await request(deviceLinks, 3, ['issue', profileId])).resolve({
    status:'invitation', code:'expires-during-approval', expiresAtMs:Date.now() + 950,
  });
  const expiringResponse = await until(() => linkDialog()?.querySelector('textarea:not([readonly])'), 'Fresh device response field did not open');
  Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(expiringResponse, 'second-device-response');
  expiringResponse.dispatchEvent(new Event('input', { bubbles:true }));
  await click('Проверить код ответа');
  const lateApproved = await request(deviceLinks, 4, ['approve', profileId, 'expires-during-approval', 'second-device-response']);
  await until(() => shown('Проверьте список устройств Paw перед новой привязкой.'), 'Approval expiry lost the possible roster change');
  lateApproved.resolve({ status:'approved', code:'late-approved-code', expiresAtMs:Date.now() + 15000 });
  await delay(50);
  check(!linkDialog().querySelector('textarea') && !button('Создать приглашение на устройство'), 'Late approval exposed a stale code or silently restarted linking');
  linkDialog().dispatchEvent(new Event('cancel', { cancelable:true }));
  await until(() => !linkDialog(), 'Expired source dialog did not close');

  const joiningHost = document.body.appendChild(document.createElement('div'));
  const joiningRoot = createRoot(joiningHost);
  const joiningLinks = [];
  let joinedProfile;
  joiningRoot.render(createElement(FriendsDeviceLinkDialog, { link:(...args) => deferred(joiningLinks, args),
    onClose:() => joiningRoot.unmount(), onPrivacyDismiss:() => joiningRoot.unmount(), onLinked:value => { joinedProfile = value; } }));
  const joiningButton = label => [...joiningHost.querySelectorAll('button')].find(item => !item.disabled && item.textContent.trim() === label);
  async function enterJoiningCode(code) {
    const input = await until(() => joiningHost.querySelector('textarea:not([readonly])'), 'Joining device could not enter a code');
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(input, code);
    input.dispatchEvent(new Event('input', { bubbles:true }));
  }
  await enterJoiningCode('expired-join-invitation');
  (await until(() => joiningButton('Создать ответ устройства'), 'Joining device could not start exchange')).click();
  (await request(joiningLinks, 0, ['respond', 'expired-join-invitation'])).resolve({
    status:'response', code:'signed-join-response', fingerprint:'d'.repeat(64), expiresAtMs:Date.now() + 650,
  });
  await until(() => joiningHost.querySelector('textarea[readonly]')?.value === 'signed-join-response', 'Joining response never appeared');
  (await until(() => joiningButton('Начать привязку заново'), 'Expired joining response could not be retired')).click();
  check(!joiningHost.querySelector('textarea'), 'Expired joining response or fingerprint stayed visible');
  (await request(joiningLinks, 1, ['cancel'])).resolve({ status:'unavailable' });
  (await until(() => joiningButton('Начать привязку заново'), 'Denied restart lost the protected joining attempt')).click();
  (await request(joiningLinks, 2, ['cancel'])).resolve({ status:'cancelled' });
  await until(() => joiningHost.querySelector('textarea:not([readonly])')?.value === '' &&
    !joiningHost.querySelector('textarea[readonly]') && !joiningButton('Начать привязку заново'), 'Verified cancel did not return to fresh invitation entry');
  await enterJoiningCode('fresh-join-invitation');
  (await until(() => joiningButton('Создать ответ устройства'), 'Joining device could not retry with the fresh invitation')).click();
  (await request(joiningLinks, 3, ['respond', 'fresh-join-invitation'])).resolve({
    status:'response', code:'fresh-join-response', fingerprint:'d'.repeat(64), expiresAtMs:Date.now() + 1200,
  });
  await until(() => joiningHost.querySelector('textarea[readonly]')?.value === 'fresh-join-response', 'Fresh joining response never appeared');
  await enterJoiningCode('signed-join-confirmation');
  (await until(() => joiningButton('Проверить подтверждение'), 'Joining device could not confirm')).click();
  const adopting = await request(joiningLinks, 4, ['adopt', 'signed-join-confirmation']);
  await until(() => joiningHost.textContent.includes('Срок действия кода привязки истёк.') && !joiningHost.querySelector('textarea'),
    'Expiry during adoption kept a code visible');
  adopting.resolve({ status:'linked', profileId });
  await until(() => joinedProfile === profileId, 'The same open dialog ignored a completed native adoption');
  joiningRoot.unmount();
  joiningHost.remove();
  delete window.desktop.linkFriendsDevice;
  const detailReads = [], detailWrites = [];
  const defaultDetails = { nickname:'', avatar:null, bio:'', customStatus:'', presence:'available',
    shareLastActivity:true, showSharedCommunity:true };
  window.desktop.getFriendsProfileDetails = (...args) => deferred(detailReads, args);
  window.desktop.setFriendsProfileDetails = (...args) => deferred(detailWrites, args);
  showPage('profile');
  const firstDetails = await request(detailReads, 0, [profileId]);
  for (const listener of listeners) listener();
  firstDetails.resolve({ status:'ready', details:{ ...defaultDetails, nickname:'Late private nickname' } });
  await click('Показать сведения Paw');
  (await request(detailReads, 1, [profileId])).resolve({ status:'ready', details:defaultDetails });
  const detailsPanel = () => profile()?.querySelector('.friends-profile-details');
  const detailsForm = () => detailsPanel()?.querySelector('form');
  const nicknameField = await until(() => detailsForm()?.querySelector('input[maxlength="64"]'), 'Profile editor did not load');
  for (const palette of [defaultTheme, themePresets[5]]) {
    for (const fontSize of [12, 18]) {
      applyTheme({ ...palette, fontSize });
      const bounds = profile().getBoundingClientRect();
      check(bounds.width <= innerWidth && detailsPanel().scrollWidth <= detailsPanel().clientWidth + 1,
        'Friends Settings overflowed the viewport at ' + fontSize + 'px in ' + palette.background);
      check(getComputedStyle(profile()).backgroundColor === (palette === defaultTheme ? 'rgb(36, 39, 49)' : 'rgb(255, 255, 255)') &&
        getComputedStyle(profile().querySelector('h1')).fontSize === (fontSize + 7) + 'px',
        'Friends Settings ignored the selected palette or text size');
    }
  }
  applyTheme(defaultTheme);
  const bioField = detailsForm().querySelector('textarea');
  const statusField = detailsForm().querySelector('input[maxlength="96"]');
  const presenceField = detailsForm().querySelector('select');
  const privacyFields = detailsForm().querySelectorAll('input[type=checkbox]');
  check(!nicknameField.value && bioField.maxLength === 512 && !statusField.value && presenceField.value === 'available'
    && [...privacyFields].every(element => element.checked) && !button('Обновить статус подтверждения'),
    'Legacy profile did not preserve the local defaults or exposed a sync-only control');
  function enterDetails(element, value) {
    Object.getOwnPropertyDescriptor(Object.getPrototypeOf(element), 'value').set.call(element, value);
    element.dispatchEvent(new Event(element.tagName === 'SELECT' ? 'change' : 'input', { bubbles:true }));
  }
  enterDetails(nicknameField, ' New Paw nickname ');
  enterDetails(bioField, 'First line\\nSecond line');
  enterDetails(statusField, 'Local status');
  enterDetails(presenceField, 'invisible');
  privacyFields[0].click();
  await click('Сохранить сведения Paw');
  const pendingDetails = await request(detailWrites, 0, [profileId, { ...defaultDetails,
    nickname:' New Paw nickname ', bio:'First line\\nSecond line', customStatus:'Local status', presence:'invisible', shareLastActivity:false }]);
  check(nicknameField.disabled && !button('Сохранить сведения Paw'), 'A second save was possible while the first was pending');
  window.dispatchEvent(new Event('blur'));
  await until(() => !detailsForm(), 'Window blur left the profile draft mounted');
  pendingDetails.resolve({ status:'ready', details: { ...defaultDetails, nickname:'Late save result' } });
  await click('Показать сведения Paw');
  (await request(detailReads, 2, [profileId])).resolve({ status:'ready', details:defaultDetails });
  await until(() => detailsForm()?.querySelector('input[maxlength="64"]'), 'Profile failed to reload after clear');
  check(document.activeElement === detailsForm().querySelector('input[maxlength="64"]'),
    'Reloading protected profile details did not return focus to the editor');
  check(!detailsForm().querySelector('input[maxlength="64"]').value && !shown('Сведения Paw сохранены.'), 'A late save restored profile data');

  const sampleCanvas = document.createElement('canvas');
  sampleCanvas.width = sampleCanvas.height = 32;
  const sampleContext = sampleCanvas.getContext('2d');
  sampleContext.fillStyle = '#648ac2';
  sampleContext.fillRect(0, 0, 32, 32);
  const avatarBlob = await new Promise(resolve => sampleCanvas.toBlob(resolve, 'image/png'));
  const transfer = new DataTransfer();
  transfer.items.add(new File([avatarBlob], 'synthetic-paw-avatar.png', { type:'image/png' }));
  window.dispatchEvent(new Event('blur'));
  await until(() => !detailsForm(), 'A file picker blur retained a protected profile view');
  const fileInput = detailsPanel().querySelector('input[type=file]');
  fileInput.files = transfer.files;
  fileInput.dispatchEvent(new Event('change', { bubbles:true }));
  (await request(detailReads, 3, [profileId])).resolve({ status:'ready', details:defaultDetails });
  const avatarDialog = await until(() => document.querySelector('dialog.avatar-editor'), 'Selected file did not open the protected crop editor');
  // ImageBitmap decodes on an actual Chrome worker. Virtual timers can
  // advance before it runs when the full test suite is using the host.
  const cropSave = await new Promise((resolve, reject) => {
    const changed = () => {
      const save = [...avatarDialog.querySelectorAll('button')].find(item =>
        item.textContent === 'Сохранить' && !item.disabled);
      const failure = avatarDialog.querySelector('[role=alert]');
      if (!save && !failure) return;
      observer.disconnect();
      if (failure) reject(new Error(failure.textContent || 'Avatar decode failed'));
      else resolve(save);
    };
    const observer = new MutationObserver(changed);
    observer.observe(avatarDialog, { attributes:true, childList:true, subtree:true });
    changed();
  });
  cropSave.click();
  await until(() => detailsPanel().querySelector('.avatar img')?.src.startsWith('data:image/webp;base64,'), 'Edited avatar was not previewed locally');
  const avatar = detailsPanel().querySelector('.avatar img').src;
  await click('Сохранить сведения Paw');
  (await request(detailWrites, 1, [profileId, { ...defaultDetails, avatar }])).resolve({ status:'ready', details:{ ...defaultDetails, avatar } });
  await until(() => shown('Сведения Paw сохранены.'), 'Profile save did not confirm persisted avatar');
  check(document.activeElement === detailsPanel().querySelector('[data-profile-result][role="status"]'),
    'Saved profile details did not focus the exact result after disabling Submit');
  const savedInvisible = { ...defaultDetails, avatar, presence:'invisible', shareLastActivity:false };
  enterDetails(detailsForm().querySelector('select'), 'invisible');
  detailsForm().querySelector('input[type=checkbox]').click();
  await click('Сохранить сведения Paw');
  (await request(detailWrites, 2, [profileId, savedInvisible])).resolve({ status:'ready', details:savedInvisible,
    presencePolicy:{ status:'pending-confirmation' } });
  const awaitingPresence = 'Сохранённая настройка присутствия ожидает подтверждения назначенного устройства.';
  const confirmedPresence = 'Назначенное устройство подтвердило сохранённую настройку присутствия.';
  const refreshPresence = 'Обновить статус подтверждения';
  await until(() => shown(awaitingPresence), 'An invisible request without its designated device was not shown as pending');
  check(!shown(confirmedPresence) && !detailsForm().querySelector('input[type=checkbox]').checked &&
    detailsForm().querySelector('select').value === 'invisible', 'Awaiting the designated device changed the saved local choice or activity opt-out');
  enterDetails(detailsForm().querySelector('input[maxlength="64"]'), 'Unsaved name');
  enterDetails(detailsForm().querySelector('select'), 'dnd');
  const savedDetailsLanguage = window.desktop.getLanguage;
  window.desktop.getLanguage = async () => 'en';
  await initializeLanguage();
  await click(refreshPresence);
  (await request(detailReads, 4, [profileId])).resolve({ status:'ready', details:savedInvisible,
    presencePolicy:{ status:'pending-confirmation' } });
  const refreshEnglish = 'Refresh confirmation status';
  await until(() => shown('The saved presence setting is awaiting confirmation from the designated device.') && button(refreshEnglish),
    'The translated pending projection or refresh control did not appear');
  check(detailsForm().querySelector('input[maxlength="64"]').value === 'Unsaved name' && detailsForm().querySelector('select').value === 'dnd' &&
    !detailsForm().querySelector('input[type=checkbox]').checked && detailWrites.length === 3,
    'Refreshing presence saved or replaced an unsaved draft or changed the activity opt-out');
  window.desktop.getLanguage = savedDetailsLanguage;
  await initializeLanguage();
  await click(refreshEnglish);
  (await request(detailReads, 5, [profileId])).resolve({ status:'ready', details:{ ...savedInvisible, presence:'away' },
    presencePolicy:{ status:'confirmed' } });
  await until(() => shown('Статус подтверждения настройки присутствия недоступен.'), 'A different saved setting was presented as confirmed');
  check(!shown(confirmedPresence) && detailsForm().querySelector('select').value === 'dnd', 'A different confirmed setting replaced an unsaved mode');
  await click(refreshPresence);
  (await request(detailReads, 6, [profileId])).resolve({ status:'ready', details:savedInvisible,
    presencePolicy:{ status:'confirmed' } });
  await until(() => shown(confirmedPresence), 'Exact designated-device confirmation was missing');
  check(detailsForm().querySelector('input[maxlength="64"]').value === 'Unsaved name' && detailsForm().querySelector('select').value === 'dnd',
    'An exact confirmation applied the newly typed but unsaved fields');
  await click('Сохранить сведения Paw');
  (await request(detailWrites, 3, [profileId, { ...savedInvisible, nickname:'Unsaved name', presence:'dnd' }]))
    .resolve({ status:'unavailable' });
  await until(() => shown('Не удалось сохранить сведения Paw.'), 'Failed profile save hid its result');
  check(document.activeElement === detailsPanel().querySelector('[data-profile-result][role="alert"]'),
    'Failed profile save did not focus the exact error while preserving the draft');
  await click(refreshPresence);
  const latePresence = await request(detailReads, 7, [profileId]);
  for (const listener of listeners) listener();
  latePresence.resolve({ status:'ready', details:savedInvisible, presencePolicy:{ status:'confirmed' } });
  await until(() => !detailsForm() && !document.querySelector('dialog.avatar-editor'), 'Privacy clear retained the avatar preview or editor');
  check(!shown(confirmedPresence) && !shown(awaitingPresence), 'A late profile confirmation revealed its state after privacy clear');
  delete window.desktop.getFriendsProfileDetails;
  delete window.desktop.setFriendsProfileDetails;
  showPage('friends');
  (await request(resumes, 1, [])).resolve({ ...history('f','Synthetic resumed private message', historyCursor), peerId });
  await until(() => shown('Synthetic resumed private message'), 'New Friends entry did not restore the latest conversation');
  const identityHeading = () => profile()?.querySelector('.friends-conversation-heading');
  check(identityHeading()?.querySelector('bdi')?.textContent === shortId(peerId) &&
    identityHeading().querySelector('.avatar') &&
    document.getElementById(identityHeading().getAttribute('aria-describedby'))?.textContent === peerId,
    'An unnamed conversation did not identify its exact peer in the heading');
  check(contacts.length === 2 && reads.length === 9, 'Resumed history started an independent directory or archive read');
  await click(labels.more);
  (await request(opens, 1, [peerId, historyCursor])).resolve({ ...history('e','Synthetic resumed older message'), peerId });
  await until(() => shown('Synthetic resumed older message'), 'Resumed conversation could not page history');
  window.dispatchEvent(new Event('blur'));
  await until(() => !shown('Synthetic resumed private message') && !shown('Synthetic resumed older message'),
    'Window blur retained resumed private history');
  check(resumes.length === 2, 'Local clear reopened private history');

  showPage('profile');
  await until(() => shown('Личный профиль PawTalk'), 'Navigation did not unmount private history');
  showPage('friends');
  const staleResume = await request(resumes, 2, []);
  for (const listener of listeners) listener();
  staleResume.resolve({ ...history('f','Synthetic late resume'), peerId });
  await until(() => button(labels.open), 'Invalidated resume did not return to Friends');
  check(!shown('Synthetic late resume'), 'Stale resume revealed private history');

  const originalAlias = 'Private test contact';
  const editorLabel = 'Изменить псевдоним';
  const clearLabel = 'Удалить псевдоним';
  const dialog = () => document.querySelector('[role="dialog"], dialog[open]');
  const aliasField = () => dialog()?.querySelector('input');
  const editorButton = label => [...(dialog()?.querySelectorAll('button') ?? [])]
    .find(element => element.textContent.trim() === label && !element.disabled);
  function enterAlias(field, value) {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, value);
    field.dispatchEvent(new Event('input', { bubbles: true }));
  }
  async function beginAliasEdit(value) {
    await click(editorLabel);
    const field = await until(aliasField, 'Private alias editor did not appear');
    if (value !== undefined) enterAlias(field, value);
    return field;
  }
  async function saveAlias(index, value) {
    (await until(() => editorButton('Сохранить'), 'Private alias cannot be saved')).click();
    return request(aliases, index, [peerId, value]);
  }
  window.desktop.setFriendsContactAlias = (...args) => deferred(aliases, args);
  const identityReviews = [];
  window.desktop.setFriendsContactIdentityConfirmation = (...args) => deferred(identityReviews, args);
  async function enterFriends(rows, resume = { status:'none' }, nextCursor = null) {
    showPage('profile');
    await until(() => shown('Личный профиль PawTalk'), 'Previous private view did not unmount');
    const resumeIndex = resumes.length;
    const listIndex = contacts.length;
    showPage('friends');
    (await request(resumes, resumeIndex, [])).resolve(resume);
    if (resume.status === 'none') {
      (await request(contacts, listIndex, [null])).resolve({ status:'ready', rows, nextCursor });
    }
  }
  async function enterConfirmed(alias) {
    await enterFriends([{ peerId, ...(alias === undefined ? {} : { alias }) }]);
    const choice = alias ?? peerId;
    await until(() => button(choice) && shown(shortId(peerId)), 'Confirmed list did not show the alias and short public ID');
    check([...profile().querySelectorAll('.friends-directory-conversation')]
      .some(item => item.getAttribute('aria-label') === (alias ? alias + ', ' + peerId : peerId) &&
        item.textContent.includes(shortId(peerId))), 'Directory lost the exact ID behind its short display');
    const openIndex = opens.length;
    await click(choice);
    (await request(opens, openIndex, [peerId, null])).resolve({
      status:'ready', peerId, ...(alias === undefined ? {} : { alias }), nextCursor:null, items:[],
    });
    await until(() => button(editorLabel) && shown(peerId), 'Confirmed conversation lost the edit action or full public ID');
    if (alias !== undefined) check(shown(alias), 'Confirmed conversation did not show its private alias');
  }

  await enterConfirmed(originalAlias);
  await click('Сверить отпечаток');
  check(shown('До независимой сверки возможна подмена'), 'Fingerprint review omitted first-contact warning');
  const fingerprint = await until(aliasField, 'Fingerprint input did not open');
  const wrongFingerprint = (peerId[0] === 'a' ? 'b' : 'a') + peerId.slice(1);
  enterAlias(fingerprint, wrongFingerprint);
  (await until(() => editorButton('Подтвердить сверку'), 'Missing verification action')).click();
  (await request(identityReviews, 0, [peerId, wrongFingerprint])).resolve({ status:'mismatch' });
  await until(() => shown('Отпечатки не совпадают.'), 'The mismatch did not stay visible');
  enterAlias(fingerprint, peerId.toUpperCase());
  (await until(() => editorButton('Подтвердить сверку'), 'Verification action did not recover')).click();
  (await request(identityReviews, 1, [peerId, peerId])).resolve({ status:'updated', identityConfirmed:true });
  await until(() => !dialog() && document.activeElement === button('Отпечаток сверен'),
    'Successful verification did not restore focus');
  await click('Отпечаток сверен');
  (await until(() => editorButton('Снять подтверждение сверки'), 'Missing clear verification action')).click();
  (await request(identityReviews, 2, [peerId, null])).resolve({ status:'updated', identityConfirmed:false });
  await until(() => !dialog() && button('Сверить отпечаток'), 'Clearing the mark left verification visible');

  await click('Сверить отпечаток');
  enterAlias(await until(aliasField, 'Review did not reopen'), peerId);
  (await until(() => editorButton('Подтвердить сверку'), 'Missing verification action')).click();
  const lateVerification = await request(identityReviews, 3, [peerId, peerId]);
  const verificationNotificationOpen = opens.length;
  showPage('friends', { notificationTarget: { peerId: secondPeer, messageId: '4'.repeat(64) },
    onNotificationHandled: () => showPage('friends') });
  (await request(opens, verificationNotificationOpen, [secondPeer, null])).resolve({
    status:'ready', peerId:secondPeer, items:[], nextCursor:null,
  });
  await until(() => !dialog() && shown(secondPeer), 'New conversation retained the previous fingerprint review');
  lateVerification.resolve({ status:'updated', identityConfirmed:true });
  await delay(25);
  check(!dialog() && !button('Отпечаток сверен') && button('Сверить отпечаток'),
    'Late verification marked the other conversation');
  await enterConfirmed(originalAlias);

  const field = await beginAliasEdit();
  check(field.value === originalAlias, 'Editor did not open with the selected contact alias');
  const updatedAlias = 'Private renamed contact';
  enterAlias(field, updatedAlias);
  (await saveAlias(0, updatedAlias)).resolve({ status:'updated', alias:updatedAlias });
  await until(() => !dialog() && shown(updatedAlias) && shown(peerId), 'Successful alias edit did not refresh the conversation');
  check(identityHeading()?.querySelector('bdi')?.textContent === updatedAlias &&
    document.getElementById(identityHeading().getAttribute('aria-describedby'))?.textContent === peerId,
    'The local alias replaced the authenticated peer ID in the conversation heading');
  await beginAliasEdit();
  (await until(() => editorButton(clearLabel), 'Missing clear action for an existing alias')).click();
  (await request(aliases, 1, [peerId, null])).resolve({ status:'updated', alias:null });
  await until(() => !dialog() && !shown(updatedAlias) && shown(peerId), 'Clearing an alias did not restore the public ID display');

  const listIndex = lists.length;
  const readIndex = reads.length;
  await click('Друзья');
  await openPeers(listIndex, [peerId]);
  await click(peerId);
  (await request(reads, readIndex, [peerId, null])).resolve({
    ...history('a', 'Synthetic alias-free archive history'), alias: 'Private archive injection',
  });
  await until(() => shown('Synthetic alias-free archive history'), 'Alias-free archive did not open');
  check(!shown('Private archive injection') && !shown(updatedAlias) && !button(editorLabel),
    'Archive revealed a private alias or its editor');

  for (const [index, trigger] of [
    [2, () => window.dispatchEvent(new Event('blur'))],
    [3, () => { for (const listener of listeners) listener(); }],
  ]) {
    await enterConfirmed(originalAlias);
    const staleAlias = 'Stale private alias ' + index;
    await beginAliasEdit(staleAlias);
    const pendingAlias = await saveAlias(index, staleAlias);
    trigger();
    await until(() => !dialog() && !button(editorLabel) && !shown(originalAlias), 'Revocation left private alias/editor on screen');
    window.dispatchEvent(new Event('focus'));
    pendingAlias.resolve({ status:'updated', alias:staleAlias });
    await delay(80);
    check(!dialog() && !button(editorLabel) && !shown(staleAlias), 'A stale alias reply reopened private UI after focus');
  }

  await enterConfirmed(originalAlias);
  await beginAliasEdit('Revoked friend edit');
  (await saveAlias(4, 'Revoked friend edit')).resolve({ status:'none' });
  await until(() => !dialog() && !button(editorLabel) && !shown(originalAlias), 'Ended friendship kept its private alias editor');

  window.desktop.markFriendsConversationRead = (...args) => deferred(marks, args);
  const unreadBadge = () => profile()?.querySelector('.friends-directory-unread');
  const unreadBoundary = () => profile()?.querySelector('.friends-conversations-unread');
  // Chrome's virtual-time DOM dump does not paint every frame. Release frame
  // callbacks explicitly after checking what React has committed to the DOM.
  const animationFrames = new Map();
  let frameId = 0;
  window.requestAnimationFrame = callback => { animationFrames.set(++frameId, callback); return frameId; };
  window.cancelAnimationFrame = id => { animationFrames.delete(id); };
  function repaint() {
    for (const [id, callback] of [...animationFrames]) {
      if (animationFrames.delete(id)) callback(performance.now());
    }
  }
  const unreadCursor = 'unread-page-cursor';
  const token = 'fixture-unread-read-token';
  const message = (id, sequence, text) => ({ messageId:id.repeat(64), sequence, text });
  const newest = {
    status:'ready', peerId, unreadFrom:3, nextCursor:unreadCursor,
    items:[message('e',5,'Unread newest'), message('d',4,'Unread next')],
  };
  const boundaryPage = {
    status:'ready', peerId, unreadFrom:3, readToken:token, nextCursor:null,
    items:[message('c',3,'First unread'), message('b',2,'Previously read'), message('a',null,'Legacy message')],
  };

  const wideAlias = 'Очень длинный псевдоним '.repeat(5).trim();
  const preview = { text: 'Длинное сообщение '.repeat(15).trim(), atMs: Date.now(), deliveryStatus:'device-delivered' };
  await enterFriends([{ peerId, alias:originalAlias, unread:3 }, { peerId:secondPeer, unread:0 },
    { peerId:'9'.repeat(64), alias:wideAlias, favorite:true, unread:103, preview }]);
  const badge = await until(unreadBadge, 'Confirmed Friends unread count was not visible');
  check(badge.textContent.trim() === '3' && badge.getAttribute('aria-label') === 'Непрочитанных сообщений: 3'
    && profile().querySelectorAll('.friends-directory-unread').length === 2 && button(shortId(secondPeer)) &&
    !button(shortId(secondPeer))?.querySelector('.friends-directory-unread'), 'Unread badge was missing, inaccessible, or shown for zero');
  const wideRow = button(wideAlias);
  const name = wideRow.querySelector('.friends-directory-name');
  const body = wideRow.querySelector('.friends-directory-preview');
  const fragment = body.querySelector('bdi');
  const timestamp = wideRow.querySelector('time');
  const unread = wideRow.querySelector('.friends-directory-unread');
  const favorite = wideRow.querySelector('.friends-directory-favorite');
  check(wideRow.getAttribute('aria-label') === wideAlias + ', ' + '9'.repeat(64) &&
    wideRow.getAttribute('aria-describedby').split(' ').join(',') === [body.id, timestamp.id, favorite.id, unread.id].join(',') &&
    unread.getAttribute('aria-label') === 'Непрочитанных сообщений: 103' && unread.textContent.trim() === '99+' &&
    wideRow.querySelector('.avatar[aria-hidden=true]') && fragment.textContent === preview.text &&
    timestamp.dateTime === new Date(preview.atMs).toISOString() && body.querySelector('[aria-label="Доставлено"]'),
    'Compact list row lost the real preview, timestamp, accessible identity, favorite or unread count');
  const narrowList = wideRow.closest('ul');
  narrowList.style.inlineSize = '180px';
  check(name.scrollWidth > name.clientWidth && fragment.scrollWidth > fragment.clientWidth &&
    getComputedStyle(name).textOverflow === 'ellipsis' && getComputedStyle(fragment).textOverflow === 'ellipsis' &&
    name.getBoundingClientRect().right <= unread.getBoundingClientRect().left &&
    name.getBoundingClientRect().width === button(shortId(secondPeer)).querySelector('.friends-directory-name').getBoundingClientRect().width &&
    timestamp.getBoundingClientRect().right === unread.getBoundingClientRect().right,
    'Narrow conversation rows did not reserve a right column and truncate both labels');
  narrowList.style.removeProperty('inline-size');
  await click('Только непрочитанные');
  await until(() => !button(shortId(secondPeer)) && button('Только непрочитанные')?.getAttribute('aria-pressed') === 'true',
    'Unread filter did not hide the read friend');
  const unreadOpen = opens.length;
  await click(originalAlias);
  (await request(opens, unreadOpen, [peerId, null])).resolve({ ...newest, alias:originalAlias });
  await until(() => shown('Unread newest') && shown('Unread next'), 'Newest unread page did not appear');
  repaint();
  check(!unreadBoundary() && marks.length === 0, 'Newest page marked read before its unread boundary was loaded');
  const olderPageIndex = opens.length;
  await click(labels.more);
  (await request(opens, olderPageIndex, [peerId, unreadCursor])).resolve({ ...boundaryPage, alias:originalAlias });
  const boundary = await until(() => animationFrames.size && unreadBoundary(), 'Unread boundary was not committed before scheduling mark');
  check(marks.length === 0, 'Unread marking ran before the scheduled post-commit callback');
  const timeline = boundary.closest('ol')?.textContent ?? profile().textContent;
  check(boundary.textContent.trim() === 'Новые сообщения' && timeline.includes('Legacy message') &&
    timeline.indexOf('Previously read') < timeline.indexOf('Новые сообщения') &&
    timeline.indexOf('Новые сообщения') < timeline.indexOf('First unread') &&
    timeline.indexOf('First unread') < timeline.indexOf('Unread newest'), 'Unread boundary did not split the confirmed timeline in reading order');
  repaint();
  const mark = await request(marks, 0, [token]);
  const archiveList = lists.length;
  const archiveRead = reads.length;
  const contactsAfterMark = contacts.length;
  await click('Друзья');
  await until(() => !shown('Unread newest') && !unreadBoundary(), 'Back kept private history visible during mark');
  await delay(50);
  repaint();
  check(contacts.length === contactsAfterMark && marks.length === 1 && !button(labels.open),
    'Back raced the pending mark, reopened the archive, or repeated the mark');
  mark.resolve({ status:'marked' });
  (await request(contacts, contactsAfterMark, [null])).resolve({ status:'ready', rows:[{ peerId }], nextCursor:null });
  await until(() => button(labels.open), 'Friends did not reopen after marking read');
  await openPeers(archiveList, [peerId]);
  await click(peerId);
  (await request(reads, archiveRead, [peerId, null])).resolve({
    status:'ready', unreadFrom:3, readToken:'fixture-archive-injection', nextCursor:null,
    items:[message('e',5,'Archive newest'), message('c',3,'Archive older'), message('a',null,'Archive legacy')],
  });
  await until(() => shown('Archive legacy'), 'Manual archive did not load');
  await delay(50);
  repaint();
  const archiveText = profile().textContent;
  check(archiveText.indexOf('Archive newest') < archiveText.indexOf('Archive older') &&
    archiveText.indexOf('Archive older') < archiveText.indexOf('Archive legacy') &&
    !unreadBoundary() && marks.length === 1, 'Manual archive changed ordering or disclosed unread state');

  for (const trigger of [
    () => window.dispatchEvent(new Event('blur')),
    () => { for (const listener of listeners) listener(); },
  ]) {
    await enterFriends([], newest);
    await until(() => shown('Unread newest') && button(labels.more), 'Resumed unread page did not appear');
    const pendingIndex = opens.length;
    await click(labels.more);
    const pendingBoundary = await request(opens, pendingIndex, [peerId, unreadCursor]);
    trigger();
    await until(() => !shown('Unread newest') && !unreadBoundary() && !unreadBadge(), 'Revocation did not clear unread UI');
    window.dispatchEvent(new Event('focus'));
    pendingBoundary.resolve({ ...boundaryPage, readToken:'stale-read-token' });
    await delay(80);
    repaint();
    check(!shown('First unread') && !unreadBoundary() && marks.length === 1, 'Stale unread page was shown or marked after revocation');
  }

  await enterFriends([], boundaryPage);
  await until(() => animationFrames.size && unreadBoundary(), 'Resumed boundary did not queue a frame');
  for (const listener of listeners) listener();
  await until(() => !unreadBoundary(), 'Revocation did not clear the committed boundary');
  repaint();
  check(marks.length === 1, 'Revocation before the scheduled frame still sent a read mark');

  const requestsMarkToken = 'requests-navigation-read-token';
  await enterFriends([], { ...boundaryPage, readToken:requestsMarkToken });
  await until(() => animationFrames.size && unreadBoundary(), 'Private conversation did not schedule mark for navigation test');
  repaint();
  const requestsMark = await request(marks, 1, [requestsMarkToken]);
  const pendingRequests = requests.length;
  const pendingResumes = resumes.length;
  showPage('requests');
  await until(() => profile()?.querySelector('h1')?.textContent === 'Запросы' && !unreadBoundary(),
    'Requests navigation left protected conversation visible');
  await delay(50);
  check(requests.length === pendingRequests, 'Requests read raced an in-flight mark');
  showPage('friends');
  await until(() => profile()?.querySelector('h1')?.textContent === 'Друзья', 'Friends navigation did not proceed while mark settled');
  await delay(50);
  check(resumes.length === pendingResumes && !unreadBoundary(), 'Re-entry resumed before the in-flight mark settled');
  showPage('requests');
  await until(() => profile()?.querySelector('h1')?.textContent === 'Запросы', 'Requests re-entry did not show its page');
  requestsMark.resolve({ status:'marked' });
  (await request(requests, pendingRequests, [null])).resolve({ status:'ready', rows:[], nextCursor:null });
  await until(() => shown('Активных запросов пока нет.'), 'Requests did not load after mark settled');
  check(requests.length === pendingRequests + 1 && resumes.length === pendingResumes && marks.length === 2,
    'Requests navigation triggered repeated reads, resume, or marks after settlement');

  window.desktop.setFriendsContactFavorite = (...args) => deferred(favorites, args);
  const addFavorite = 'Добавить в избранное';
  const removeFavorite = 'Убрать из избранного';
  const favoriteBadge = () => profile()?.querySelector('.friends-directory-favorite');
  const rankedAlias = 'Ranked fixture friend';
  const rankedPeer = { peerId:secondPeer, alias:rankedAlias, unread:1 };
  const target = { peerId, alias:originalAlias, unread:3 };
  const pinned = { ...target, favorite:true };
  const favoriteCursor = 'favorite-fixture-cursor';
  function position(first, second) {
    const before = button(first);
    const after = button(second);
    return Boolean(before && after && (before.compareDocumentPosition(after) & Node.DOCUMENT_POSITION_FOLLOWING));
  }
  const favoritePage = rows => ({ status:'ready', rows, nextCursor:null });
  const favoriteConversation = favorite => ({
    ...history('e', 'Synthetic favorite history'), peerId, alias:originalAlias, ...(favorite ? { favorite:true } : {}),
  });
  async function openFavoriteConversation(favorite) {
    const index = opens.length;
    await click(originalAlias);
    (await request(opens, index, [peerId, null])).resolve(favoriteConversation(favorite));
    await until(() => button(favorite ? removeFavorite : addFavorite) && shown(originalAlias) && shown(peerId),
      'Live conversation did not expose its correct favorite action, alias and public ID');
  }

  await enterFriends([rankedPeer], { status:'none' }, favoriteCursor);
  const nextFavorites = contacts.length;
  await click(labels.more);
  (await request(contacts, nextFavorites, [favoriteCursor])).resolve(favoritePage([target]));
  await until(() => button(rankedAlias) && button(originalAlias), 'Sorted Friends page did not preserve earlier rows');
  check(position(rankedAlias, originalAlias) && !favoriteBadge() && profile().querySelectorAll('.friends-directory-unread').length === 2,
    'Favorite fixture reset backend order, aliases or unread counts');
  const directorySearch = profile().querySelector('.friends-directory-search');
  const contactField = directorySearch.querySelector('input');
  const setContactQuery = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  setContactQuery.call(contactField, peerId);
  contactField.dispatchEvent(new Event('input', { bubbles:true }));
  const exactIdQuery = contacts.length;
  directorySearch.requestSubmit();
  (await request(contacts, exactIdQuery, [null, undefined, peerId])).resolve(favoritePage([rankedPeer]));
  await until(() => button(rankedAlias) && contactField.value === peerId,
    'Full-ID search was replaced with the short display label');
  await click('Сбросить поиск');
  (await request(contacts, exactIdQuery + 1, [null])).resolve(favoritePage([rankedPeer, target]));
  await until(() => button(originalAlias) && contactField.value === '', 'Full-ID search did not restore the list');
  setContactQuery.call(contactField, 'Ranked');
  contactField.dispatchEvent(new Event('input', { bubbles:true }));
  const directoryQuery = contacts.length;
  directorySearch.requestSubmit();
  const matchesCursor = 'directory-search-cursor';
  (await request(contacts, directoryQuery, [null, undefined, 'Ranked']))
    .resolve({ ...favoritePage([rankedPeer]), nextCursor:matchesCursor });
  await until(() => button(rankedAlias) && !button(originalAlias), 'Profile search did not replace the unfiltered list');
  await click(labels.more);
  (await request(contacts, directoryQuery + 1, [matchesCursor, undefined, 'Ranked'])).resolve(favoritePage([]));
  await click('Сбросить поиск');
  (await request(contacts, directoryQuery + 2, [null])).resolve(favoritePage([rankedPeer, target]));
  await until(() => button(originalAlias) && contactField.value === '', 'Clearing search did not restore the full list');
  setContactQuery.call(contactField, 'Ranked');
  contactField.dispatchEvent(new Event('input', { bubbles:true }));
  directorySearch.requestSubmit();
  (await request(contacts, directoryQuery + 3, [null, undefined, 'Ranked'])).resolve({ status:'locked' });
  await until(() => !profile().querySelector('.friends-directory-search'), 'Locked result exposed protected query');
  await click('Обновить список');
  (await request(contacts, directoryQuery + 4, [null])).resolve(favoritePage([rankedPeer, target]));
  await until(() => button(originalAlias) && profile().querySelector('.friends-directory-search input')?.value === '',
    'Reopening the protected list reused a query from before lock');
  const onlinePage = contacts.length;
  await click('В сети');
  (await request(contacts, onlinePage, [null, undefined, undefined, true])).resolve(
    favoritePage([{ ...rankedPeer, onlineUntilMs: Date.now() + 1200 }]));
  await until(() => button(rankedAlias) && !button(originalAlias) && button('В сети')?.getAttribute('aria-pressed') === 'true',
    'Online mode did not display only its protected status page');
  await until(() => !button(rankedAlias) && shown('Нет друзей с актуальным статусом.'), 'The expired online row remained visible');
  await click('Все друзья');
  (await request(contacts, onlinePage + 1, [null])).resolve(favoritePage([rankedPeer, target]));
  await until(() => button(originalAlias), 'Returning to all contacts did not restore the full directory');
  await click('В сети');
  (await request(contacts, onlinePage + 2, [null, undefined, undefined, true])).resolve({ status:'unavailable' });
  await until(() => shown('Список пока недоступен.') && button('Все друзья') && !button('Все друзья').disabled,
    'A failed online request did not leave the All friends escape available');
  await click('Все друзья');
  (await request(contacts, onlinePage + 3, [null])).resolve(favoritePage([rankedPeer, target]));
  await until(() => button(originalAlias), 'All friends did not restore the list after an online filter failure');
  await openFavoriteConversation(false);
  await click(addFavorite);
  (await request(favorites, 0, [peerId, true])).resolve({ status:'unavailable' });
  await until(() => button(addFavorite) && shown('Не удалось изменить избранное. Попробуйте ещё раз.'),
    'Failed favorite update discarded the conversation or displayed an optimistic result');
  await click(addFavorite);
  (await request(favorites, 1, [peerId, true])).resolve({ status:'updated', favorite:true });
  await until(() => button(removeFavorite) && shown('Synthetic favorite history') && shown(originalAlias),
    'Successful favorite update did not retain the confirmed conversation');
  const favoriteFirstPage = contacts.length;
  await click('Друзья');
  (await request(contacts, favoriteFirstPage, [null])).resolve(favoritePage([pinned, rankedPeer]));
  const pinnedBadge = await until(favoriteBadge, 'Favorite indication did not appear after first-page refresh');
  check(position(originalAlias, rankedAlias) && pinnedBadge.getAttribute('aria-label') === 'Избранное' &&
    pinnedBadge.id && button(originalAlias)?.getAttribute('aria-describedby')?.split(' ').includes(pinnedBadge.id) &&
    profile().querySelectorAll('.friends-directory-unread').length === 2,
    'Favorite row lost backend ordering, accessible indication, alias or unread badges');

  await openFavoriteConversation(true);
  await click(removeFavorite);
  const unpin = await request(favorites, 2, [peerId, false]);
  const unpinnedFirstPage = contacts.length;
  await click('Друзья');
  await until(() => !shown('Synthetic favorite history') && !button(removeFavorite), 'Back kept private favorite history while writing');
  await delay(50);
  check(contacts.length === unpinnedFirstPage && !button(labels.open), 'Back raced a pending favorite or enabled archive too early');
  unpin.resolve({ status:'updated', favorite:false });
  (await request(contacts, unpinnedFirstPage, [null])).resolve(favoritePage([rankedPeer, target]));
  await until(() => position(rankedAlias, originalAlias) && !favoriteBadge(), 'Unfavorite did not refetch the first page in backend order');

  const favoriteArchiveList = lists.length;
  const favoriteArchiveRead = reads.length;
  await openPeers(favoriteArchiveList, [peerId]);
  await click(peerId);
  (await request(reads, favoriteArchiveRead, [peerId, null])).resolve({ ...favoriteConversation(true) });
  await until(() => shown('Synthetic favorite history'), 'Archived fixture history did not load');
  check(!button(addFavorite) && !button(removeFavorite) && !favoriteBadge(), 'Archive exposed favorite metadata or actions');

  const favoriteRequests = requests.length;
  showPage('requests');
  (await request(requests, favoriteRequests, [null])).resolve(favoritePage([
    { peerId, direction:'incoming', expiresAtMs:Date.now() + 60_000, favorite:true },
  ]));
  await until(() => shown('Входящий запрос'), 'Requests fixture with unexpected favorite did not render');
  check(!button(addFavorite) && !button(removeFavorite) && !favoriteBadge(), 'Requests exposed favorite metadata or actions');

  for (const trigger of [
    () => window.dispatchEvent(new Event('blur')),
    () => { for (const listener of listeners) listener(); },
  ]) {
    await enterFriends([target]);
    await openFavoriteConversation(false);
    const favoriteIndex = favorites.length;
    await click(addFavorite);
    const awaitingFavorite = await request(favorites, favoriteIndex, [peerId, true]);
    trigger();
    await until(() => !shown('Synthetic favorite history') && !shown(originalAlias) && !favoriteBadge(),
      'Revocation did not clear private favorite UI');
    window.dispatchEvent(new Event('focus'));
    awaitingFavorite.resolve({ status:'updated', favorite:true });
    await delay(70);
    check(!button(removeFavorite) && !favoriteBadge() && !shown(originalAlias),
      'Late favorite response restored private data after revocation');
  }

  await enterFriends([target]);
  await openFavoriteConversation(false);
  const ineligibleFavorite = favorites.length;
  await click(addFavorite);
  (await request(favorites, ineligibleFavorite, [peerId, true])).resolve({ status:'none' });
  await until(() => !shown('Synthetic favorite history') && !button(addFavorite), 'Ineligible friend left its private favorite action open');

  window.desktop.saveFriendsDraft = (...args) => deferred(draftSaves, args);
  const draftEditor = () => profile()?.querySelector('.friends-draft-editor textarea');
  const savedDraft = () => shown('Черновик сохранён.');
  const lineBreak = String.fromCharCode(10);
  const multiline = ['  Черновик **жирный**', '', 'Точная строка 🐾  ', ''].join(lineBreak);
  const originalDraftToken = 'fixture-confirmed-draft-token';
  const draftPageCursor = 'fixture-draft-history-cursor';
  const initialDraftPage = (draftToken, draft, nextCursor = null) => ({
    ...favoriteConversation(true), draftToken, ...(draft === undefined ? {} : { draft }), nextCursor,
  });
  const exactDraft = value => draftEditor()?.value === value;
  function editDraft(value) {
    const field = draftEditor();
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(field, value);
    field.dispatchEvent(new Event('input', { bubbles:true }));
  }
  async function openDraft(draftToken, draft, nextCursor = null) {
    const index = opens.length;
    await click(originalAlias);
    (await request(opens, index, [peerId, null])).resolve(initialDraftPage(draftToken, draft, nextCursor));
    await until(() => exactDraft(draft ?? ''), 'Protected draft did not restore the exact saved value');
  }
  async function saveDraft(value, token) {
    const index = draftSaves.length;
    editDraft(value);
    return request(draftSaves, index, [peerId, value, token]);
  }
  await enterFriends([pinned, rankedPeer]);
  await openDraft(originalDraftToken, multiline, draftPageCursor);
  check(draftEditor().labels[0]?.firstChild?.textContent.trim() === 'Черновик сообщения' &&
    shown('Отправка пока недоступна. Черновик сохраняется на этом устройстве.') &&
    ![...profile().querySelectorAll('button')].some(element =>
      ((element.getAttribute('aria-label') ?? '') + element.textContent).includes('Отправить')),
    'Draft editor lacks a label, local-only notice or exposes a send action');
  check(draftSaves.length === 0 && button(removeFavorite) && button(editorLabel) && shown(originalAlias),
    'Restoring a draft triggered a redundant save or reset private conversation metadata');

  const formattedPage = opens.length;
  await click(labels.more);
  (await request(opens, formattedPage, [peerId, draftPageCursor])).resolve({
    ...history('a', 'Synthetic older message while composing'), peerId, alias:originalAlias, favorite:true,
  });
  await until(() => shown('Synthetic older message while composing') && exactDraft(multiline),
    'History pagination dropped the local draft or its token');

  const wordStart = multiline.indexOf('Точная');
  const fieldToFormat = draftEditor();
  fieldToFormat.focus();
  fieldToFormat.setSelectionRange(wordStart, wordStart + 'Точная'.length);
  fieldToFormat.dispatchEvent(new Event('select'));
  const boldAction = await until(() => document.querySelector('.chat-format-toolbar button[aria-label="Жирный"]'),
    'Draft did not use the shared text formatting toolbar');
  const formattingIndex = draftSaves.length;
  boldAction.click();
  const formattedDraft = multiline.replace('Точная', '**Точная**');
  (await request(draftSaves, formattingIndex, [peerId, formattedDraft, originalDraftToken])).resolve({ status:'saved' });
  await until(() => exactDraft(formattedDraft) && savedDraft(), 'Formatting the draft did not persist the actual textarea edit');

  const firstEdit = multiline + 'first edit';
  const finalEdit = multiline + 'last rapid edit';
  const superseded = await saveDraft(firstEdit, originalDraftToken);
  const newestEdit = await saveDraft(finalEdit, originalDraftToken);
  newestEdit.resolve({ status:'saved' });
  await until(() => savedDraft() && exactDraft(finalEdit), 'Newest rapid draft edit failed to save');
  superseded.resolve({ status:'superseded' });
  await delay(60);
  check(exactDraft(finalEdit) && savedDraft(), 'Late superseded save changed the latest draft');

  const retryText = multiline + 'needs durable retry';
  (await saveDraft(retryText, originalDraftToken)).resolve({ status:'unavailable' });
  await until(() => shown('Не удалось сохранить черновик.') && button(labels.retry) && exactDraft(retryText),
    'Genuine write failure did not keep the draft and offer retry');
  const retryIndex = draftSaves.length;
  await click(labels.retry);
  (await request(draftSaves, retryIndex, [peerId, retryText, originalDraftToken])).resolve({ status:'saved' });
  await until(() => savedDraft() && exactDraft(retryText), 'Retry did not persist the exact latest draft');

  const unsavedText = retryText + ' unsaved failure';
  (await saveDraft(unsavedText, originalDraftToken)).resolve({ status:'unavailable' });
  await until(() => shown('Не удалось сохранить черновик.'), 'Second genuine failure did not report status');
  const returnIndex = contacts.length;
  await click('Друзья');
  (await request(contacts, returnIndex, [null])).resolve(favoritePage([pinned, rankedPeer]));
  await until(() => favoriteBadge() && unreadBadge(), 'Draft navigation dropped favorite and unread indicators');
  check(!draftEditor() && !shown(unsavedText), 'In-app navigation left unsaved text visible');
  const reopenedToken = 'fixture-new-draft-token';
  await openDraft(reopenedToken, retryText);
  (await saveDraft('', reopenedToken)).resolve({ status:'saved' });
  await until(() => savedDraft() && exactDraft(''), 'Empty edit did not clear the saved draft');

  const savedCount = draftSaves.length;
  const archiveDraftList = lists.length;
  const archiveDraftRead = reads.length;
  await click('Друзья');
  await openPeers(archiveDraftList, [peerId]);
  await click(peerId);
  (await request(reads, archiveDraftRead, [peerId, null])).resolve(initialDraftPage('archive-injected-token', 'Private injected archive draft'));
  await until(() => shown('Synthetic favorite history'), 'Archive with injected draft fields did not render');
  check(!draftEditor() && !shown('Private injected archive draft') && draftSaves.length === savedCount, 'Archive exposed or saved a draft');

  const draftRequests = requests.length;
  showPage('requests');
  (await request(requests, draftRequests, [null])).resolve(favoritePage([
    { peerId, direction:'incoming', expiresAtMs:Date.now() + 60_000, draft:'Private request draft', draftToken:'unsafe-request-token' },
  ]));
  await until(() => shown('Входящий запрос'), 'Requests with injected draft fields did not render');
  check(!draftEditor() && !shown('Private request draft'), 'Requests exposed a draft');

  for (const trigger of [
    () => window.dispatchEvent(new Event('blur')),
    () => { for (const listener of listeners) listener(); },
  ]) {
    await enterFriends([pinned]);
    await openDraft(reopenedToken);
    const pendingDraft = await saveDraft('Private staged draft before revoke', reopenedToken);
    trigger();
    await until(() => !draftEditor() && !shown('Synthetic favorite history'), 'Privacy revoke left draft or history in the renderer');
    window.dispatchEvent(new Event('focus'));
    pendingDraft.resolve({ status:'saved' });
    await delay(70);
    check(!draftEditor() && !shown('Private staged draft before revoke') && !savedDraft(),
      'Late draft save restored protected UI after revocation');
  }

  await enterFriends([pinned]);
  const pendingDraftOpen = opens.length;
  await click(originalAlias);
  const delayedOpen = await request(opens, pendingDraftOpen, [peerId, null]);
  for (const listener of listeners) listener();
  delayedOpen.resolve(initialDraftPage(reopenedToken, 'Private late draft read'));
  await delay(70);
  check(!draftEditor() && !shown('Private late draft read'), 'Late conversation response restored a revoked draft');

  window.desktop.searchFriendsHistory = (...args) => deferred(searches, args);
  const peerSearchLabel = 'Поиск в диалоге';
  const archiveSearchLabel = 'Поиск по истории';
  const noSearchMatches = 'Ничего не найдено.';
  const searchDialog = () => document.querySelector('.friends-history-search');
  const searchInput = () => searchDialog()?.querySelector('input');
  const searchControl = label => [...(searchDialog()?.querySelectorAll('button') ?? [])]
    .find(element => element.textContent.trim() === label && !element.disabled &&
      element.getAttribute('aria-disabled') !== 'true');
  const searchContinuation = () => searchControl(labels.more);
  const searchShows = text => (searchDialog()?.textContent ?? '').includes(text);
  const searchPage = (items, nextCursor = null) => ({ status:'ready', items, nextCursor });
  const searchHit = (owner, id, text, sequence = 1) => ({ peerId:owner, messageId:id.repeat(64), sequence, text });
  const searchHistoryCursor = 'older-current-conversation';
  function enterSearchQuery(query) {
    const field = searchInput();
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, query);
    field.dispatchEvent(new Event('input', { bubbles:true }));
  }
  async function showSearch(label) {
    const opener = await until(() => button(label), 'Missing local search opener: ' + label);
    opener.click();
    await until(() => searchInput() && document.activeElement === searchInput(), 'Local search did not focus the query input');
    check(searchInput().labels[0]?.firstChild?.textContent.trim() === 'Поисковый запрос', 'Local search lost its input label');
    return opener;
  }
  async function requestSearch(query, scope, cursor = null) {
    const index = searches.length;
    if (cursor === null) enterSearchQuery(query);
    (await until(cursor === null ? () => searchControl('Найти') : searchContinuation, 'Missing local search action')).click();
    return request(searches, index, [scope, query, cursor]);
  }
  async function closeSearch(opener) {
    (await until(() => searchControl(labels.close), 'Missing local search close')).click();
    await until(() => !searchDialog() && document.activeElement === opener, 'Closing search did not restore opening control focus');
  }

  async function openSearchResult(text) {
    const action = await until(() => [...(searchDialog()?.querySelectorAll('.friends-history-search-results li') ?? [])]
      .find(row => row.querySelector('p')?.textContent === text)?.querySelector('button'),
    'Missing history action for the search result');
    action.click();
  }

  await enterFriends([pinned]);
  await openDraft(reopenedToken, retryText, searchHistoryCursor);
  const previousDraftSaves = draftSaves.length;
  const peerOpener = await showSearch(peerSearchLabel);
  enterSearchQuery('local query without submitting');
  const noAutoSearch = searches.length;
  await delay(50);
  check(searches.length === noAutoSearch, 'Local search sent input before explicit submit');
  const peerQuery = 'protected peer phrase';
  const firstPeerCursor = 'peer-search-first-continuation';
  const secondPeerCursor = 'peer-search-second-continuation';
  (await requestSearch(peerQuery, peerId)).resolve(searchPage([
    searchHit(peerId, 'a', 'Synthetic confirmed search hit'),
  ], firstPeerCursor));
  await until(() => searchShows('Synthetic confirmed search hit'), 'Confirmed search first hit did not appear');
  const beforePeerContinuation = searches.length;
  await delay(50);
  check(searches.length === beforePeerContinuation, 'Search continued automatically past a nonempty result page');
  (await requestSearch(peerQuery, peerId, firstPeerCursor)).resolve(searchPage([], secondPeerCursor));
  const oldContinuation = await request(searches, beforePeerContinuation + 1, [peerId, peerQuery, secondPeerCursor]);
  check(searchShows('Synthetic confirmed search hit') && !searchContinuation(), 'Empty search page lost results or exposed a manual action');
  check(!searchShows(noSearchMatches), 'Empty intermediate search page showed terminal no-match message');
  const replacementQuery = 'new private search query';
  enterSearchQuery(replacementQuery);
  await until(() => !searchShows('Synthetic confirmed search hit'), 'Changing the query retained earlier results');
  const callsBeforeStaleQuery = searches.length;
  oldContinuation.resolve(searchPage([], 'stale-query-continuation'));
  await delay(70);
  check(searches.length === callsBeforeStaleQuery, 'An empty late page continued a stale query');
  const beforeReplacement = searches.length;
  (await requestSearch(replacementQuery, peerId)).resolve(searchPage([], 'terminal-empty-cursor'));
  (await request(searches, beforeReplacement + 1, [peerId, replacementQuery, 'terminal-empty-cursor'])).resolve(searchPage([]));
  await until(() => searchShows(noSearchMatches), 'Terminal no-match response lacked feedback');
  check(!searchContinuation(), 'Terminal search rendered another page action');
  await closeSearch(peerOpener);
  check(exactDraft(retryText) && draftSaves.length === previousDraftSaves && button(removeFavorite) &&
    button(editorLabel) && shown(originalAlias), 'Search changed protected draft, alias or favorite controls');

  const beforeCurrentResult = [opens.length, reads.length, draftSaves.length];
  await showSearch(peerSearchLabel);
  (await requestSearch('jump to a currently loaded result', peerId)).resolve(searchPage([
    searchHit(peerId, 'e', 'Snippet for the loaded result'),
  ]));
  await openSearchResult('Snippet for the loaded result');
  await until(() => !searchDialog() && document.activeElement?.matches('.friends-conversations-messages li') &&
    document.activeElement.textContent.includes('Synthetic favorite history'), 'Current result did not focus the actual message');
  check(exactDraft(retryText) && beforeCurrentResult.join(',') === [opens.length, reads.length, draftSaves.length].join(','),
    'Jumping to an already loaded result reopened history or wrote the draft');

  const railButton = () => document.querySelector('#paw-search-rail .friends-nav-search');
  async function showRailSearch() {
    const opener = await until(() => railButton()?.getAttribute('aria-disabled') !== 'true' && railButton(),
      'Missing available Paw rail search');
    opener.focus();
    opener.click();
    await until(() => searchInput() && document.activeElement === searchInput(), 'Paw rail search did not focus the query');
    check(searchDialog().getAttribute('aria-label') === archiveSearchLabel, 'Rail search did not open in global scope');
    return opener;
  }
  const conversationBeforeRailSearch = opens.length;
  const conversationRailSearch = await showRailSearch();
  (await requestSearch('synthetic global query from a conversation', null)).resolve(searchPage([
    searchHit(secondPeer, 'b', 'Synthetic rail hit from another dialog'),
  ]));
  await until(() => searchShows('Synthetic rail hit from another dialog'), 'Rail search was narrowed to the current dialog');
  const beforeEscape = searches.length;
  const escapeQuery = 'global search cancelled during automatic continuation';
  const escapeCursor = 'active-archive-cursor-at-escape';
  (await requestSearch(escapeQuery, null)).resolve(searchPage([], escapeCursor));
  const lateAfterEscape = await request(searches, beforeEscape + 1, [null, escapeQuery, escapeCursor]);
  searchDialog().dispatchEvent(new Event('cancel', { cancelable:true }));
  await until(() => !searchDialog() && document.activeElement === conversationRailSearch, 'Escape did not restore Paw rail focus');
  lateAfterEscape.resolve(searchPage([], 'archive-cursor-after-escape'));
  await delay(50);
  check(searches.length === beforeEscape + 2, 'Escape allowed another automatic search request');
  check(exactDraft(retryText) && draftSaves.length === previousDraftSaves && opens.length === conversationBeforeRailSearch,
    'Rail search remounted or saved the active conversation');

  await showSearch(peerSearchLabel);
  (await requestSearch('older current conversation result', peerId)).resolve(searchPage([
    { ...searchHit(peerId, 'f', 'Current older outgoing snippet', null), direction:'outgoing', sentAtMs:500 },
  ]));
  const oldCurrentPage = opens.length;
  const oldArchiveReads = reads.length;
  await openSearchResult('Current older outgoing snippet');
  const nextAfterCurrent = 'after-older-current-conversation';
  (await request(opens, oldCurrentPage, [peerId, searchHistoryCursor])).resolve({
    ...history('f', 'Wrong incoming row in current history', nextAfterCurrent), peerId, alias:originalAlias, favorite:true,
    outgoingHistory:true, items:[
      history('f', 'Wrong incoming row in current history').items[0],
      { messageId:'f'.repeat(64), text:'Older outgoing original in current history', sequence:null, direction:'outgoing', sentAtMs:500 },
    ],
  });
  await until(() => !searchDialog() && document.activeElement?.matches('.friends-conversations-messages li.friends-outgoing-message') &&
    document.activeElement.textContent.includes('Older outgoing original in current history'), 'Search did not jump to the exact older current row');
  check(exactDraft(retryText) && reads.length === oldArchiveReads && draftSaves.length === previousDraftSaves,
    'Jumping to older current history rewrote the draft or used the archive path');

  const pendingSearchDraft = retryText + ' while finding an older result';
  const searchDraftSave = await saveDraft(pendingSearchDraft, reopenedToken);
  await showSearch(peerSearchLabel);
  (await requestSearch('bounded continuation for older current result', peerId)).resolve(searchPage([
    searchHit(peerId, '9', 'Result beyond the automatic page budget'),
  ]));
  const boundedJump = opens.length;
  await openSearchResult('Result beyond the automatic page budget');
  let continued = nextAfterCurrent;
  for (let index = 0; index < 4; index++) {
    const page = await request(opens, boundedJump + index, [peerId, continued]);
    continued = 'bounded-search-history-' + index;
    page.resolve({ ...history(String(index + 1), 'Protected continued history ' + index, continued),
      peerId, alias:originalAlias, favorite:true });
  }
  await until(() => shown('Чтобы найти выбранное сообщение, загрузите более раннюю историю.') &&
    shown('Protected continued history 3') && !searchDialog(), 'Bounded search jump lost checked pages or its continuation');
  check(opens.length === boundedJump + 4 && exactDraft(pendingSearchDraft) && shown('Сохраняем…'),
    'Search jumped beyond its budget or lost the in-flight draft');
  searchDraftSave.resolve({ status:'saved' });
  await until(() => savedDraft() && exactDraft(pendingSearchDraft), 'Search discarded a draft that finished saving');
  await click(labels.more);
  (await request(opens, boundedJump + 4, [peerId, continued])).resolve({
    ...history('9', 'Original found through the saved continuation'), peerId, alias:originalAlias, favorite:true,
  });
  await until(() => document.activeElement?.textContent.includes('Original found through the saved continuation'),
    'Manual continuation did not focus the original result');

  const searchArchiveList = lists.length;
  const searchArchiveContacts = contacts.length;
  await click('Друзья');
  (await request(contacts, searchArchiveContacts, [null])).resolve(favoritePage([pinned]));
  await until(() => button(originalAlias), 'Confirmed directory did not settle before archive search');
  await openPeers(searchArchiveList, [peerId, secondPeer]);
  const archiveOpener = await showSearch(archiveSearchLabel);
  const archiveQuery = 'local archive phrase';
  // Match the number of empty continuations from the native scale run.
  const emptyArchiveCursors = Array.from({ length:96 }, (_, index) => 'archive-empty-continuation-' + index);
  const archiveSearchCursor = emptyArchiveCursors[0];
  const nextResultsCursor = 'archive-next-visible-results';
  const retryCursor = 'archive-retry-after-successful-empty-page';
  const beforeArchiveSearch = searches.length;
  (await requestSearch(archiveQuery, null)).resolve(searchPage([], archiveSearchCursor));
  for (const [index, emptyCursor] of emptyArchiveCursors.entries()) {
    const pendingPage = await request(searches, beforeArchiveSearch + index + 1, [null, archiveQuery, emptyCursor]);
    check(!searchShows(noSearchMatches) && !searchContinuation(), 'Empty archive continuation exposed an incomplete terminal state');
    pendingPage.resolve(index + 1 < emptyArchiveCursors.length ? searchPage([], emptyArchiveCursors[index + 1]) : searchPage([
      searchHit(secondPeer, 'c', 'Synthetic cross-peer legacy archive hit', null),
    ], nextResultsCursor));
  }
  await until(() => searchShows('Synthetic cross-peer legacy archive hit') && searchShows(secondPeer) && searchContinuation(),
    'Archive-wide search did not show hit and full peer ID');
  const afterArchiveHit = searches.length;
  (await requestSearch(archiveQuery, null, nextResultsCursor)).resolve(searchPage([], retryCursor));
  (await request(searches, afterArchiveHit + 1, [null, archiveQuery, retryCursor])).resolve({ status:'invalid-request' });
  const retry = await until(() => searchControl('Повторить'), 'Expired continuation did not offer Retry');
  check(searchShows('Synthetic cross-peer legacy archive hit'), 'Failure discarded prior valid results');
  retry.click();
  (await request(searches, afterArchiveHit + 2, [null, archiveQuery, retryCursor])).resolve(searchPage([], archiveSearchCursor));
  const retryAfterRepeat = await until(() => searchControl('Повторить'), 'Repeated cursor did not stop the automatic search');
  await delay(50);
  check(searches.length === afterArchiveHit + 3, 'Repeated cursor issued another request');
  retryAfterRepeat.click();
  (await request(searches, afterArchiveHit + 3, [null, archiveQuery, retryCursor])).resolve(searchPage([
    searchHit(peerId, 'd', 'Synthetic archive hit after Retry'),
  ]));
  await until(() => searchShows('Synthetic archive hit after Retry'), 'Retry did not resume the last valid continuation');
  check(searchShows('Synthetic cross-peer legacy archive hit') && !searchContinuation(), 'Retry lost prior results or did not finish');
  await closeSearch(archiveOpener);

  const filterOpener = await showSearch(archiveSearchLabel);
  function searchField(label) {
    return [...(searchDialog()?.querySelectorAll('label') ?? [])]
      .find(element => element.textContent.trim() === label)?.querySelector('input');
  }
  const senderField = () => searchField('ID отправителя');
  const fromField = () => searchField('Дата сообщения с');
  const toField = () => searchField('Дата сообщения по');
  const linksField = () => searchField('Только сообщения со ссылками');
  const attachmentField = () => searchDialog()?.querySelector('select');
  function changeAttachmentKind(value) {
    const field = attachmentField();
    field.value = value;
    field.dispatchEvent(new Event('change', { bubbles:true }));
  }
  function changeFilter(field, value) {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, value);
    field.dispatchEvent(new Event('input', { bubbles:true }));
  }
  async function applyFilteredSearch(scope, filters, cursor = null) {
    const index = searches.length;
    (await until(cursor === null ? () => searchControl('Найти') : searchContinuation,
      'Missing filtered search action')).click();
    return request(searches, index, filters === undefined ? [scope, '', cursor] : [scope, '', cursor, filters]);
  }
  check(senderField() && fromField()?.type === 'date' && toField()?.type === 'date' &&
    linksField()?.type === 'checkbox' && !searchControl('Найти'), 'Global filter labels or empty-search validation are missing');
  changeFilter(senderField(), 'c'.repeat(63));
  await until(() => searchShows('Введите полный ID отправителя из 64 шестнадцатеричных символов.'),
    'Incomplete sender ID was not rejected');
  check(!searchControl('Найти'), 'Search accepted an incomplete sender ID');
  changeFilter(senderField(), profileId.toUpperCase());
  (await applyFilteredSearch(null, { fromMs:null, toMs:null, linksOnly:false, senderId:profileId })).resolve(searchPage([
    { ...searchHit(peerId, '6', 'My outgoing message in global search', null), direction:'outgoing', sentAtMs:700 },
  ]));
  await until(() => searchShows('My outgoing message in global search'), 'Global sender filter did not accept the own profile ID');
  changeFilter(senderField(), secondPeer);
  (await applyFilteredSearch(null, { fromMs:null, toMs:null, linksOnly:false, senderId:secondPeer })).resolve(searchPage([]));
  await until(() => searchShows(noSearchMatches), 'Sender-only search did not accept empty text');

  changeFilter(fromField(), '2026-02-01');
  changeFilter(toField(), '2026-01-31');
  await until(() => searchShows('Дата начала не может быть позже даты окончания.'), 'Inverted local date range was not rejected');
  check(!searchControl('Найти'), 'Search accepted an inverted local date range');
  changeFilter(fromField(), '2026-01-31');
  linksField().click();
  const localDay = {
    fromMs:new Date(2026, 0, 31).getTime(),
    toMs:new Date(2026, 1, 1).getTime(),
    linksOnly:true,
    senderId:secondPeer,
  };
  const dailyCursor = 'daily-filter-continuation';
  (await applyFilteredSearch(null, localDay)).resolve(searchPage([
    searchHit(secondPeer, 'a', 'Synthetic filter hit before edit'),
  ], dailyCursor));
  await until(() => searchShows('Synthetic filter hit before edit'), 'Filtered search hit did not appear');
  const staleFilter = await applyFilteredSearch(null, localDay, dailyCursor);
  linksField().click();
  await until(() => !searchShows('Synthetic filter hit before edit'), 'Filter edit retained earlier results');
  const callsBeforeStaleFilter = searches.length;
  staleFilter.resolve(searchPage([], 'stale-filter-continuation'));
  await delay(60);
  check(searches.length === callsBeforeStaleFilter, 'An empty late page continued stale filters');
  (await applyFilteredSearch(null, { ...localDay, linksOnly:false })).resolve(searchPage([]));
  await until(() => searchShows(noSearchMatches), 'Filter-only query did not show its terminal no-match status');

  changeFilter(senderField(), '');
  changeFilter(fromField(), '');
  changeFilter(toField(), '');
  linksField().click();
  (await applyFilteredSearch(null, { fromMs:null, toMs:null, linksOnly:true })).resolve(searchPage([
    searchHit(peerId, 'c', 'https://fixture.invalid/ <img src=x>'),
    { ...searchHit(peerId, 'c', 'https://fixture.invalid/ outgoing result', null), direction:'outgoing', sentAtMs:1000 },
  ]));
  await until(() => searchShows('https://fixture.invalid/ <img src=x>'), 'Links-only search did not accept blank text');
  check(searchShows('Исходящее') && searchShows('outgoing result') &&
    searchDialog().querySelector('.friends-history-search-results time').dateTime === new Date(1000).toISOString(),
    'Outgoing search result did not retain its direction or sent timestamp');
  check(!searchDialog().querySelector('.friends-history-search-results img, .friends-history-search-results a, .friends-history-search-results video'),
    'Local search opened rich or remote content from a received snippet');
  check(attachmentField()?.labels[0].firstChild.textContent.trim() === 'Тип вложения' &&
    [...attachmentField().options].map(option => option.value + '=' + option.textContent).join(',') ===
      '=Любой тип,image=Изображение,video=Видео,file=Файл',
    'Attachment filter is missing its accessible label or displays internal keys');
  changeFilter(senderField(), secondPeer);
  changeFilter(fromField(), '2026-01-31');
  changeFilter(toField(), '2026-01-31');
  changeAttachmentKind('image');
  const imageFilters = { ...localDay, attachmentKind:'image' };
  const imageCursor = 'image-filter-continuation';
  (await applyFilteredSearch(null, imageFilters)).resolve(searchPage([
    searchHit(secondPeer, 'a', 'Synthetic image result'),
  ], imageCursor));
  await until(() => searchShows('Synthetic image result'), 'Media filter did not combine with dates, sender, and links');
  const previousKind = await applyFilteredSearch(null, imageFilters, imageCursor);
  changeAttachmentKind('video');
  await until(() => !searchShows('Synthetic image result'), 'Changing the media kind kept the old page');
  previousKind.resolve(searchPage([searchHit(secondPeer, 'b', 'Synthetic stale media result')]));
  await delay(60);
  check(!searchShows('Synthetic stale media result'), 'Changing the media kind admitted a late previous page');
  (await applyFilteredSearch(null, { ...localDay, attachmentKind:'video' })).resolve(searchPage([]));
  await until(() => searchShows(noSearchMatches), 'Video filter did not restart from the first page');
  changeAttachmentKind('');
  (await applyFilteredSearch(null, localDay)).resolve(searchPage([]));
  await until(() => searchShows(noSearchMatches), 'Any type was sent instead of omitting the media filter');
  changeFilter(senderField(), '');
  changeFilter(fromField(), '');
  changeFilter(toField(), '');
  linksField().click();
  changeAttachmentKind('file');
  (await applyFilteredSearch(null, { fromMs:null, toMs:null, linksOnly:false, attachmentKind:'file' })).resolve(searchPage([]));
  await until(() => searchShows(noSearchMatches), 'File-only search did not permit a blank query');
  await closeSearch(filterOpener);

  await showSearch(archiveSearchLabel);
  (await requestSearch('open a saved history result', null)).resolve(searchPage([
    { ...searchHit(secondPeer, 'c', 'Saved outgoing result snippet', null), direction:'outgoing', sentAtMs:500 },
  ]));
  const archivedPeerRead = reads.length;
  const archiveResultOpens = opens.length;
  await openSearchResult('Saved outgoing result snippet');
  const nextResultCursor = 'saved-result-older-history';
  (await request(reads, archivedPeerRead, [secondPeer, null])).resolve(history('c', 'An incoming message sharing the saved ID', nextResultCursor));
  const olderResultPage = await request(reads, archivedPeerRead + 1, [secondPeer, nextResultCursor]);
  check(!document.activeElement?.textContent.includes('An incoming message sharing the saved ID'),
    'Search focused the same ID from the wrong message direction');
  olderResultPage.resolve({
    status:'ready', nextCursor:null, outgoingHistory:true, items:[
      { messageId:'c'.repeat(64), text:'Synthetic archived peer history', sequence:null, direction:'outgoing', sentAtMs:500 },
    ],
  });
  await until(() => document.activeElement?.matches('.friends-conversations-messages li.friends-outgoing-message') &&
    document.activeElement.textContent.includes('Synthetic archived peer history'), 'Older outgoing result did not receive focus');
  check(opens.length === archiveResultOpens && !draftEditor(), 'Opening an archive result requested a live conversation or a draft');
  const archivedPeerOpener = await showSearch(peerSearchLabel);
  check(senderField() && fromField()?.type === 'date' && linksField()?.type === 'checkbox',
    'Peer-scoped search omitted the sender or local message filters');
  changeFilter(senderField(), profileId);
  (await applyFilteredSearch(secondPeer, { fromMs:null, toMs:null, linksOnly:false, senderId:profileId })).resolve(searchPage([
    { ...searchHit(secondPeer, 'b', 'My outgoing message in this dialog', null), direction:'outgoing', sentAtMs:900 },
  ]));
  await until(() => searchShows('My outgoing message in this dialog'), 'Own sender filter lost the selected peer');
  changeFilter(senderField(), '');
  (await requestSearch(archiveQuery, secondPeer)).resolve(searchPage([
    searchHit(secondPeer, 'd', 'Synthetic archived peer hit'),
  ]));
  await until(() => searchShows('Synthetic archived peer hit'), 'Archived peer search did not constrain its request');
  await closeSearch(archivedPeerOpener);

  await showRailSearch();
  (await requestSearch('archive result before privacy revoke', null)).resolve(searchPage([
    searchHit(peerId, '8', 'Sensitive cross-peer result'),
  ]));
  const revokedArchiveRead = reads.length;
  await openSearchResult('Sensitive cross-peer result');
  (await request(reads, revokedArchiveRead, [peerId, null])).resolve(history('7', 'Pending archived result first page', 'archived-revoke-older'));
  const staleArchive = await request(reads, revokedArchiveRead + 1, [peerId, 'archived-revoke-older']);
  for (const listener of listeners) listener();
  staleArchive.resolve(history('8', 'Synthetic revoked archive result', 'archived-revoke-must-not-continue'));
  await delay(70);
  check(!searchDialog() && !shown('Synthetic revoked archive result') && reads.length === revokedArchiveRead + 2,
    'Privacy revoke allowed a late archive result or requested another page');

  for (const trigger of [
    () => window.dispatchEvent(new Event('blur')),
    () => { for (const listener of listeners) listener(); },
  ]) {
    await enterFriends([], initialDraftPage(reopenedToken, retryText));
    await showSearch(peerSearchLabel);
    const pendingIndex = searches.length;
    const privacyCursor = 'next-before-privacy-revoke';
    (await requestSearch('late protected search', peerId)).resolve(searchPage([], privacyCursor));
    const staleSearch = await request(searches, pendingIndex + 1, [peerId, 'late protected search', privacyCursor]);
    trigger();
    await until(() => !searchDialog() && !draftEditor(), 'Privacy revoke retained a search modal or protected draft');
    window.dispatchEvent(new Event('focus'));
    staleSearch.resolve(searchPage([], 'late-protected-continuation'));
    await delay(70);
    check(!searchDialog() && searches.length === pendingIndex + 2, 'Privacy revoke allowed a late search to continue');
  }

  showPage('add-contact');
  await until(() => profile()?.querySelector('h1')?.textContent === 'Добавить контакт', 'Add Contact page did not open before the rail search');
  const addContactRailSearch = await showRailSearch();
  (await requestSearch('synthetic search from add contact', null)).resolve(searchPage([
    searchHit(secondPeer, 'c', 'Synthetic rail hit while adding a contact'),
  ]));
  await until(() => searchShows('Synthetic rail hit while adding a contact'), 'Global rail search failed on another Paw page');
  await closeSearch(addContactRailSearch);
  check(profile()?.querySelector('h1')?.textContent === 'Добавить контакт', 'Rail search changed the active Paw page');
  await showRailSearch();
  const revokedRailSearch = await requestSearch('revoked synthetic rail query', null);
  for (const listener of listeners) listener();
  await until(() => !searchDialog(), 'Privacy clear left the standalone Paw rail modal visible');
  revokedRailSearch.resolve(searchPage([searchHit(secondPeer, 'd', 'Synthetic revoked rail result')]));
  await delay(50);
  check(!searchDialog() && !shown('Synthetic revoked rail result'), 'A revoked rail response reopened the protected search');

  window.desktop.setFriendsContactHidden = (...args) => deferred(hiddenActions, args);
  window.desktop.onFriendsDirectoryChanged = callback => {
    directoryListeners.add(callback);
    return () => { directoryListeners.delete(callback); };
  };
  const publishDirectoryChange = () => { for (const callback of directoryListeners) callback(); };
  const hiddenToggle = 'Скрытые диалоги';
  const hideConversation = 'Скрыть диалог';
  const restoreConversation = 'Вернуть в список друзей';
  const emptyHiddenName = 'Hidden friend with no history';
  const emptyHiddenPeerId = 'd'.repeat(64);
  const emptyRestored = { peerId:emptyHiddenPeerId, alias:emptyHiddenName };
  const hiddenTarget = { ...pinned, hidden:true };
  const activeTarget = { ...pinned, unread:4 };
  async function chooseHiddenList(rows) {
    const index = contacts.length;
    await click(hiddenToggle);
    (await request(contacts, index, [null, true])).resolve(favoritePage(rows));
    await until(() => button(hiddenToggle)?.getAttribute('aria-pressed') === 'true', 'Hidden mode did not become active');
  }
  async function toggleConversationHidden(targetPeer, hidden, action) {
    const index = hiddenActions.length;
    await click(action);
    return request(hiddenActions, index, [targetPeer, hidden]);
  }
  async function showHiddenFixtureConversation(alias, owner, page) {
    const index = opens.length;
    await click(alias);
    (await request(opens, index, [owner, null])).resolve(page);
    await until(() => button(page.hidden ? restoreConversation : hideConversation), 'Confirmed history lacked visibility action');
  }

  await enterFriends([pinned, rankedPeer]);
  await click('Только непрочитанные');
  const authorizedDraft = initialDraftPage(reopenedToken, retryText);
  await showHiddenFixtureConversation(originalAlias, peerId, authorizedDraft);
  check(exactDraft(retryText) && button(removeFavorite), 'Opening visibility controls modified the draft or favorite');
  const hide = await toggleConversationHidden(peerId, true, hideConversation);
  const afterHide = contacts.length;
  hide.resolve({ status:'updated', hidden:true });
  (await request(contacts, afterHide, [null])).resolve(favoritePage([rankedPeer]));
  await until(() => button(rankedAlias) && !button(originalAlias) && !draftEditor(), 'Hide left a dialog in the visible list');
  check(button('Только непрочитанные')?.getAttribute('aria-pressed') === 'true', 'Hide reset the current unread filter');

  await chooseHiddenList([hiddenTarget, { ...emptyRestored, hidden:true }]);
  await until(() => button(originalAlias) && !button(emptyHiddenName), 'Hidden list did not retain the unread filter');
  await click('Только непрочитанные');
  await until(() => button(originalAlias) && button(emptyHiddenName), 'Hidden list did not display confirmed hidden rows');
  check(favoriteBadge() && unreadBadge()?.textContent.trim() === '3', 'Hide reset the favorite or unread count');
  await showHiddenFixtureConversation(emptyHiddenName, emptyHiddenPeerId, {
    status:'ready', peerId:emptyHiddenPeerId, alias:emptyHiddenName, hidden:true, nextCursor:null, items:[],
    draftToken:'fixture-empty-hidden-token',
  });
  check(shown('Сохранённых входящих сообщений пока нет.') && exactDraft(''), 'An empty hidden conversation lost access or composer');
  const restore = await toggleConversationHidden(emptyHiddenPeerId, false, restoreConversation);
  const afterRestore = contacts.length;
  restore.resolve({ status:'updated', hidden:false });
  (await request(contacts, afterRestore, [null])).resolve(favoritePage([rankedPeer, emptyRestored]));
  await until(() => button(emptyHiddenName) && !button(originalAlias) && button(hiddenToggle)?.getAttribute('aria-pressed') !== 'true',
    'Restore of an empty hidden conversation did not return to the normal Friends list');

  await chooseHiddenList([hiddenTarget]);
  await until(() => button(originalAlias), 'Hidden peer absent before wake event');
  check(directoryListeners.size === 1, 'Friends directory wake listener was not registered exactly once');
  const hiddenRefresh = contacts.length;
  publishDirectoryChange();
  const firstWakeRefresh = await request(contacts, hiddenRefresh, [null, true]);
  publishDirectoryChange();
  publishDirectoryChange();
  check(contacts.length === hiddenRefresh + 1, 'Directory signals started concurrent hidden list reads');
  firstWakeRefresh.resolve(favoritePage([hiddenTarget]));
  (await request(contacts, hiddenRefresh + 1, [null, true])).resolve(favoritePage([]));
  await until(() => shown('Скрытых диалогов пока нет.') && !button(originalAlias), 'Incoming wake did not refresh the current hidden list');
  check(contacts.length === hiddenRefresh + 2, 'Overlapping signals did not coalesce into one fresh hidden list read');
  const visibleRefresh = contacts.length;
  await click(hiddenToggle);
  (await request(contacts, visibleRefresh, [null])).resolve(favoritePage([activeTarget, rankedPeer, emptyRestored]));
  await until(() => button(originalAlias) && favoriteBadge() && unreadBadge()?.textContent.trim() === '4',
    'Woken friend lost favorite, alias, or updated unread count in the normal list');
  await showHiddenFixtureConversation(originalAlias, peerId, authorizedDraft);
  const beforeOpenSignal = contacts.length;
  publishDirectoryChange();
  await delay(60);
  check(exactDraft(retryText) && button(removeFavorite) && contacts.length === beforeOpenSignal,
    'Directory wake interrupted an open confirmed conversation');

  const hiddenAgain = await toggleConversationHidden(peerId, true, hideConversation);
  const beforeArchive = contacts.length;
  hiddenAgain.resolve({ status:'updated', hidden:true });
  (await request(contacts, beforeArchive, [null])).resolve(favoritePage([rankedPeer]));
  await until(() => button(rankedAlias), 'Normal Friends list did not complete before archive');
  const archivedHiddenList = lists.length;
  const archivedHiddenRead = reads.length;
  await openPeers(archivedHiddenList, [peerId]);
  await click(peerId);
  (await request(reads, archivedHiddenRead, [peerId, null])).resolve({ ...history('e', 'Synthetic hidden peer archive'), hidden:true });
  await until(() => shown('Synthetic hidden peer archive'), 'Hidden conversation disappeared from archive');
  check(!button(hideConversation) && !button(restoreConversation) && !button(hiddenToggle), 'Archive exposed Friends visibility controls');
  const hiddenRequests = requests.length;
  showPage('requests');
  (await request(requests, hiddenRequests, [null])).resolve(favoritePage([
    { peerId, direction:'incoming', expiresAtMs:Date.now() + 60_000, hidden:true },
  ]));
  await until(() => shown('Входящий запрос') && shown(peerId), 'Visibility filtering affected incoming Requests');
  check(!button(hiddenToggle) && !button(hideConversation) && !button(restoreConversation), 'Requests exposed Friends visibility controls');

  await enterFriends([rankedPeer]);
  const pendingHidden = contacts.length;
  await click(hiddenToggle);
  const staleHidden = await request(contacts, pendingHidden, [null, true]);
  const restoreFocusMethod = document.hasFocus;
  document.hasFocus = () => false;
  try {
    window.dispatchEvent(new Event('blur'));
    publishDirectoryChange();
    const privatePreview = 'Private preview after backgrounding';
    staleHidden.resolve(favoritePage([{ ...hiddenTarget, preview: { ...preview, text:privatePreview } }]));
    await delay(70);
    check(!button(originalAlias) && !shown(originalAlias) && !shown(privatePreview) && !draftEditor() &&
      contacts.length === pendingHidden + 1,
      'Background directory signal or late hidden read exposed private rows');
  } finally {
    document.hasFocus = restoreFocusMethod;
  }
  window.desktop.removeFriendsHistoryMessage = (...args) => deferred(removals, args);
  await enterFriends([{ peerId }]);
  const removeOpen = opens.length;
  await click(peerId);
  const removable = history('d', 'Synthetic message to remove').items[0];
  const remaining = { ...history('e', 'Synthetic message to keep').items[0], sequence:2 };
  (await request(opens, removeOpen, [peerId, null])).resolve({
    status:'ready', peerId, items:[remaining, removable], nextCursor:null, unreadFrom:1,
    draft:'Durable draft', draftToken:'remove-draft-token',
  });
  const removeButton = text => [...profile().querySelectorAll('.friends-conversations-messages li')]
    .find(row => row.textContent.includes(text))?.querySelector('.friends-message-remove');
  const removalDialog = () => profile()?.querySelector('dialog.friends-message-removal[open]');
  const modalButton = label => [...(removalDialog()?.querySelectorAll('button') ?? [])]
    .find(control => control.textContent.trim() === label && !control.disabled);
  const removeTrigger = await until(() => removeButton(removable.text), 'Confirmed message lacked a removal action');
  removeTrigger.click();
  const cancelRemoval = await until(() => modalButton('Отмена'), 'Removal dialog did not offer cancellation');
  check(removalDialog().textContent.includes('Сообщение будет удалено только из истории на этом устройстве.') &&
    removals.length === 0, 'Opening removal dialog sent a mutation or omitted local-only scope');
  cancelRemoval.click();
  await until(() => !removalDialog() && document.activeElement === removeTrigger, 'Cancel did not restore message action focus');
  check(shown(removable.text), 'Cancel removed a message');

  const unsavedDraft = 'Unsaved text retained through local removal';
  const draftBeforeRemove = draftSaves.length;
  editDraft(unsavedDraft);
  (await request(draftSaves, draftBeforeRemove, [peerId, unsavedDraft, 'remove-draft-token'])).resolve({ status:'unavailable' });
  await until(() => shown('Не удалось сохранить черновик.'), 'Unsaved draft setup failed');
  removeTrigger.click();
  (await until(() => modalButton('Удалить'), 'Removal confirmation missing')).click();
  (await request(removals, 0, [peerId, removable.messageId])).resolve({ status:'unavailable' });
  await until(() => removalDialog()?.textContent.includes('Не удалось удалить сообщение. Попробуйте ещё раз.'),
    'Removal failure lost its message or lacked a retry status');
  check(shown(removable.text) && opens.length === removeOpen + 1, 'Removal failure changed the displayed history');
  modalButton('Удалить').click();
  (await request(removals, 1, [peerId, removable.messageId])).resolve({ status:'removed' });
  (await request(opens, removeOpen + 1, [peerId, null])).resolve({
    status:'ready', peerId, items:[remaining], nextCursor:null, unreadFrom:2, readToken:'replacement-read-token',
    draft:'Durable draft', draftToken:'replacement-draft-token',
  });
  await until(() => !removalDialog() && !shown(removable.text) && shown(remaining.text) &&
    document.activeElement?.matches('.friends-conversation-heading') &&
    document.activeElement.querySelector('bdi')?.textContent === shortId(peerId),
    'Success did not refresh from page one or restore history focus');
  check(draftEditor()?.value === unsavedDraft && draftSaves.length === draftBeforeRemove + 1,
    'History refresh discarded or automatically submitted the unsaved draft');
  await until(() => animationFrames.size && unreadBoundary()?.nextElementSibling?.textContent.includes(remaining.text),
    'Removing the first unread row did not restore the new unread boundary');
  const markAfterRemove = marks.length;
  repaint();
  (await request(marks, markAfterRemove, ['replacement-read-token'])).resolve({ status:'marked' });
  await click('Повторить');
  (await request(draftSaves, draftBeforeRemove + 1, [peerId, unsavedDraft, 'replacement-draft-token'])).resolve({ status:'saved' });
  await until(savedDraft, 'Retry after refresh did not save with the replacement token');

  await enterFriends([]);
  const archiveRemoveList = lists.length;
  const archiveRemoveRead = reads.length;
  await openPeers(archiveRemoveList, [secondPeer]);
  await click(secondPeer);
  const archivedMessage = history('f', 'Synthetic former-friend message');
  (await request(reads, archiveRemoveRead, [secondPeer, null])).resolve(archivedMessage);
  (await until(() => removeButton(archivedMessage.items[0].text), 'Former-friend message lacked local removal')).click();
  (await until(() => modalButton('Удалить'), 'Archive confirmation missing')).click();
  (await request(removals, 2, [secondPeer, archivedMessage.items[0].messageId])).resolve({ status:'removed' });
  (await request(reads, archiveRemoveRead + 1, [secondPeer, null])).resolve({ status:'ready', items:[], nextCursor:null });
  await until(() => !removalDialog() && shown('Сохранённых входящих сообщений пока нет.') &&
    !shown(archivedMessage.items[0].text), 'Empty former-friend history did not refresh');

  await enterFriends([{ peerId }]);
  const staleRemoveOpen = opens.length;
  await click(peerId);
  (await request(opens, staleRemoveOpen, [peerId, null])).resolve({ ...history('d', 'Synthetic late removal'), peerId });
  (await until(() => removeButton('Synthetic late removal'), 'Missing late removal setup')).click();
  (await until(() => modalButton('Удалить'), 'Missing late removal confirmation')).click();
  const staleRemoval = await request(removals, 3, [peerId, 'd'.repeat(64)]);
  window.dispatchEvent(new Event('blur'));
  await until(() => !removalDialog() && !shown('Synthetic late removal'), 'Blur retained removal preview or private history');
  staleRemoval.resolve({ status:'removed' });
  await delay(70);
  check(opens.length === staleRemoveOpen + 1 && !removalDialog() && !shown('Synthetic late removal'),
    'A late removal rebound to the cleared view');

  const clearCalls = [];
  window.desktop.clearFriendsHistory = (...args) => deferred(clearCalls, args);
  const clearHistoryLabel = 'Очистить историю';
  const clearingDialog = () => profile()?.querySelector('dialog.friends-history-clearing[open]');
  const clearDialogButton = label => [...(clearingDialog()?.querySelectorAll('button') ?? [])]
    .find(control => control.textContent.trim() === label && !control.disabled);
  async function confirmClear(index, targetPeer) {
    (await until(() => clearDialogButton(clearHistoryLabel), 'Missing clear history confirmation')).click();
    return request(clearCalls, index, [targetPeer]);
  }
  const clearedPage = (targetPeer, draftToken) => ({
    status:'ready', peerId:targetPeer, items:[], nextCursor:null,
    ...(draftToken ? { draft:'Stored clear fixture draft', draftToken } : {}),
  });
  const richHistory = (targetPeer, caption) => ({
    status:'ready', peerId:targetPeer, items:[history('e', caption).items[0], history('f', 'Second local clear fixture message').items[0]],
    nextCursor:'fixture-clear-older-page',
    draft:'Stored clear fixture draft', draftToken:'fixture-clear-draft',
  });

  await enterFriends([{ peerId }]);
  const clearOpen = opens.length;
  await click(peerId);
  const firstHistory = richHistory(peerId, 'Synthetic confirmed whole-history item');
  (await request(opens, clearOpen, [peerId, null])).resolve(firstHistory);
  const clearTrigger = await until(() => button(clearHistoryLabel), 'Confirmed history lacked a clear action');
  clearTrigger.click();
  const cancelClear = await until(() => clearDialogButton('Отмена'), 'Clear confirmation lacked explicit cancel');
  check(clearingDialog().textContent.includes('История диалога будет удалена только на этом устройстве.') &&
    clearCalls.length === 0, 'Opening confirmation performed clear or omitted local-only scope');
  cancelClear.click();
  await until(() => !clearingDialog() && document.activeElement === clearTrigger, 'Cancel clear did not restore opener focus');
  check(shown(firstHistory.items[0].text) && shown(firstHistory.items[1].text), 'Cancel cleared history');

  const localDraft = 'Unsaved text preserved through whole-history clear';
  const clearDraftSaves = draftSaves.length;
  editDraft(localDraft);
  (await request(draftSaves, clearDraftSaves, [peerId, localDraft, 'fixture-clear-draft'])).resolve({ status:'unavailable' });
  await until(() => shown('Не удалось сохранить черновик.'), 'Could not prepare unsaved draft before clear');
  clearTrigger.click();
  (await confirmClear(0, peerId)).resolve({ status:'unavailable' });
  await until(() => clearingDialog()?.textContent.includes('Не удалось очистить историю. Попробуйте ещё раз.'),
    'Unavailable clear lost the confirmation or failed to offer retry');
  check(shown(firstHistory.items[0].text) && exactDraft(localDraft) && opens.length === clearOpen + 1,
    'Failed local clear changed message history or attempted refresh');
  (await confirmClear(1, peerId)).resolve({ status:'cleared' });
  (await request(opens, clearOpen + 1, [peerId, null])).resolve(clearedPage(peerId, 'fixture-clear-draft-new-token'));
  await until(() => !clearingDialog() && shown('Сохранённых входящих сообщений пока нет.') &&
    !shown(firstHistory.items[0].text) && !shown(firstHistory.items[1].text) &&
    document.activeElement?.matches('.friends-conversation-heading') &&
    document.activeElement.querySelector('bdi')?.textContent === shortId(peerId),
    'Whole clear did not refresh confirmed history from page one');
  check(exactDraft(localDraft) && draftSaves.length === clearDraftSaves + 1 && !unreadBoundary() && !button(clearHistoryLabel),
    'Successful clear reset the draft, retained old unread state, or offered redundant clear');
  await click(labels.retry);
  (await request(draftSaves, clearDraftSaves + 1, [peerId, localDraft, 'fixture-clear-draft-new-token'])).resolve({ status:'saved' });
  await until(savedDraft, 'Unsaved input could not retry after clear renewed the draft token');
  const clearedSearch = await showSearch(peerSearchLabel);
  (await requestSearch(firstHistory.items[0].text, peerId)).resolve(searchPage([]));
  await until(() => searchShows(noSearchMatches), 'Search did not show an empty result after local history clear');
  await closeSearch(clearedSearch);

  await enterFriends([]);
  const wholeArchiveList = lists.length;
  const wholeArchiveRead = reads.length;
  await openPeers(wholeArchiveList, [secondPeer]);
  await click(secondPeer);
  const formerHistory = richHistory(secondPeer, 'Synthetic former history to clear');
  (await request(reads, wholeArchiveRead, [secondPeer, null])).resolve(formerHistory);
  await click(clearHistoryLabel);
  (await confirmClear(2, secondPeer)).resolve({ status:'cleared' });
  (await request(reads, wholeArchiveRead + 1, [secondPeer, null])).resolve(clearedPage(secondPeer));
  await until(() => !clearingDialog() && !shown(formerHistory.items[0].text) &&
    shown('Сохранённых входящих сообщений пока нет.'), 'Former-friend archive did not clear and refresh from page one');
  check(!draftEditor() && !button(clearHistoryLabel), 'Cleared former history offered a live-only composer or repeated action');

  for (const trigger of [
    () => window.dispatchEvent(new Event('blur')),
    () => { for (const listener of listeners) listener(); },
  ]) {
    await enterFriends([{ peerId }]);
    const staleClearOpen = opens.length;
    await click(peerId);
    (await request(opens, staleClearOpen, [peerId, null])).resolve(firstHistory);
    await click(clearHistoryLabel);
    const withheld = await confirmClear(clearCalls.length, peerId);
    trigger();
    await until(() => !clearingDialog() && !draftEditor() && !shown(firstHistory.items[0].text), 'Revocation kept a clear dialog or private data');
    withheld.resolve({ status:'cleared' });
    await delay(70);
    check(opens.length === staleClearOpen + 1 && !clearingDialog() && !shown(firstHistory.items[0].text),
      'Late clear response refreshed a revoked history');
  }
  const bookmarkWrites = [];
  const bookmarkLists = [];
  window.desktop.setFriendsMessageBookmark = (...args) => deferred(bookmarkWrites, args);
  window.desktop.listFriendsMessageBookmarks = (...args) => deferred(bookmarkLists, args);
  const bookmarkDialog = () => profile()?.querySelector('dialog.friends-bookmarks-dialog[open]');
  const bookmarkDialogControl = label => [...(bookmarkDialog()?.querySelectorAll('button') ?? [])]
    .find(control => control.textContent.trim() === label && !control.disabled);
  const bookmarkToggle = label => [...(profile()?.querySelectorAll('button[aria-label]') ?? [])]
    .find(control => control.getAttribute('aria-label') === label && !control.closest('.friends-outgoing-message'));
  const addBookmarkLabel = 'Добавить в закладки';
  const removeBookmarkLabel = 'Удалить закладку';
  const bookmarksLabel = 'Закладки сообщений';
  const openBookmarkLabel = 'Открыть сообщение в истории';
  const savedBookmark = { ...history('a', 'Synthetic message to bookmark').items[0], bookmarked:true };
  const olderBookmarkLabel = 'Second synthetic bookmark';
  const incomingBookmarkSpoiler = 'Hidden inbound bookmark text';
  const olderBookmark = { ...history('c', olderBookmarkLabel + ' ||' + incomingBookmarkSpoiler + '||').items[0], bookmarked:true };
  const earlierOriginal = history('e', 'Protected original on a later page').items[0];
  const outgoingBookmarkLabel = 'Same ID in the other direction';
  const outgoingBookmarkSpoiler = 'Hidden outbound bookmark text';
  const sameIdOutgoing = { messageId:olderBookmark.messageId, text:outgoingBookmarkLabel + ' ||' + outgoingBookmarkSpoiler + '||',
    direction:'outgoing', sequence:null, sentAtMs:500, deliveryStatus:'device-delivered', canBookmark:true };
  const bookmarkFile = '__Literal report__.pdf';

  await enterFriends([{ peerId }]);
  const bookmarkOpen = opens.length;
  await click(peerId);
  (await request(opens, bookmarkOpen, [peerId, null])).resolve({
    status:'ready', peerId, items:[history('a', savedBookmark.text).items[0], sameIdOutgoing], nextCursor:'first-earlier-bookmark-page',
    draft:'Retained bookmark fixture draft', draftToken:'bookmark-fixture-draft',
  });
  (await until(() => bookmarkToggle(addBookmarkLabel), 'Missing bookmark action in confirmed conversation')).click();
  (await request(bookmarkWrites, 0, [peerId, savedBookmark.messageId, true])).resolve({ status:'updated', bookmarked:true });
  await until(() => bookmarkToggle(removeBookmarkLabel), 'Saved bookmark did not update its message control');
  const bookmarkOpener = await until(() => button(bookmarksLabel), 'Could not open the private bookmark list');
  bookmarkOpener.click();
  (await request(bookmarkLists, 0, [peerId, null])).resolve({ status:'ready', items:[savedBookmark], nextCursor:'fixture-bookmark-cursor' });
  await until(() => bookmarkDialog()?.textContent.includes(savedBookmark.text), 'Protected bookmarks did not display');
  check(bookmarkDialog().textContent.includes('Закладки видны только вам на этом устройстве.'), 'Bookmarks omitted local scope');
  (await until(() => bookmarkDialogControl('Показать ещё'), 'Bookmark pagination was missing')).click();
  (await request(bookmarkLists, 1, [peerId, 'fixture-bookmark-cursor'])).resolve({
    status:'ready', items:[olderBookmark], nextCursor:'invalidated-on-removal',
  });
  await until(() => bookmarkDialog()?.textContent.includes(olderBookmarkLabel), 'Second bookmark page was lost');
  check(bookmarkDialog().textContent.includes('Спойлер') && !bookmarkDialog().textContent.includes(incomingBookmarkSpoiler),
    'The private bookmark displayed the original incoming spoiler');
  (await until(() => bookmarkDialogControl(removeBookmarkLabel), 'Missing removal in bookmark list')).click();
  (await request(bookmarkWrites, 1, [peerId, savedBookmark.messageId, false])).resolve({ status:'updated', bookmarked:false });
  (await request(bookmarkLists, 2, [peerId, null])).resolve({ status:'unavailable' });
  await until(() => bookmarkDialog()?.textContent.includes(olderBookmarkLabel) &&
    !bookmarkDialog()?.textContent.includes(savedBookmark.text), 'Bookmark removal lost another bookmark or kept the removed item');
  (await until(() => bookmarkDialogControl('Повторить'), 'Bookmark refresh failure did not offer retry')).click();
  (await request(bookmarkLists, 3, [peerId, null])).resolve({ status:'ready', items:[olderBookmark], nextCursor:null });
  await until(() => !bookmarkDialogControl('Повторить') && bookmarkDialog()?.querySelectorAll('ol li').length === 1,
    'Restarted bookmark listing duplicated an existing row');
  (await until(() => bookmarkDialogControl('Закрыть'), 'Missing private bookmark close')).click();
  await until(() => !bookmarkDialog() && document.activeElement === bookmarkOpener &&
    exactDraft('Retained bookmark fixture draft') && bookmarkToggle(addBookmarkLabel),
    'Bookmark actions reset the draft or kept a stale toggle');
  check(opens.length === bookmarkOpen + 1 && shown(savedBookmark.text), 'Removing bookmark changed conversation history');

  const deepBookmarkList = bookmarkLists.length;
  const marksBeforeBookmark = marks.length;
  bookmarkOpener.click();
  (await request(bookmarkLists, deepBookmarkList, [peerId, null])).resolve({ status:'ready', items:[olderBookmark], nextCursor:null });
  (await until(() => bookmarkDialogControl(openBookmarkLabel), 'The bookmark did not offer navigation')).click();
  (await request(opens, bookmarkOpen + 1, [peerId, 'first-earlier-bookmark-page'])).resolve({ peerId,
    ...history('7', 'Another incoming message before the bookmarked message', 'next-earlier-bookmark-page') });
  (await request(opens, bookmarkOpen + 2, [peerId, 'next-earlier-bookmark-page'])).resolve({ status:'ready', peerId,
    items:[olderBookmark], nextCursor:'bookmark-scan-cursor-0', unreadFrom:olderBookmark.sequence, readToken:'bookmark-unused-read-token' });
  await until(() => document.activeElement?.matches('.friends-conversations-messages li') &&
    document.activeElement.textContent.includes(olderBookmarkLabel), 'Bookmark did not focus the exact incoming row after paging');
  const incomingSpoiler = document.activeElement.querySelector('button.chat-spoiler[aria-expanded="false"]');
  check(incomingSpoiler?.textContent === incomingBookmarkSpoiler, 'Opening a bookmark lost or revealed the original spoiler');
  incomingSpoiler.click();
  check(incomingSpoiler.getAttribute('aria-expanded') === 'true', 'The original spoiler could not be revealed explicitly');
  check(!bookmarkDialog() && exactDraft('Retained bookmark fixture draft') && shown(savedBookmark.text) && shown(outgoingBookmarkLabel),
    'Bookmark navigation reset the draft or replaced loaded history');
  check(marks.length === marksBeforeBookmark, 'Bookmark pagination attempted to acknowledge unread coverage');

  const outRow = () => [...profile().querySelectorAll('li.friends-outgoing-message')].find(row => row.textContent.includes(outgoingBookmarkLabel));
  const outWrite = bookmarkWrites.length;
  (await until(() => outRow()?.querySelector('button[aria-label="' + addBookmarkLabel + '"]'), 'Missing outgoing bookmark action')).click();
  (await request(bookmarkWrites, outWrite, [peerId, sameIdOutgoing.messageId, true, 'outgoing']))
    .resolve({ status:'updated', bookmarked:true });
  await until(() => outRow()?.querySelector('button[aria-label="' + removeBookmarkLabel + '"]'), 'Outgoing bookmark did not update only its row');
  const outgoingList = bookmarkLists.length;
  bookmarkOpener.click();
  const mixedBookmarks = { status:'ready', items:[olderBookmark, { ...sameIdOutgoing, bookmarked:true },
    { ...history('d', bookmarkFile).items[0], bookmarked:true,
      attachment:{ name:bookmarkFile, kind:'file', mediaType:'application/pdf', bytes:20 } }], nextCursor:null };
  (await request(bookmarkLists, outgoingList, [peerId, null])).resolve(mixedBookmarks);
  const outgoingBookmarkRow = () => [...(bookmarkDialog()?.querySelectorAll('ol li') ?? [])]
    .find(row => row.textContent.includes(outgoingBookmarkLabel) && row.textContent.includes('Исходящее'));
  const openOutgoingBookmark = await until(() => outgoingBookmarkRow()?.querySelector('button'),
    'Outgoing bookmark was not identified in the mixed list');
  check(outgoingBookmarkRow().textContent.includes('Спойлер') && !bookmarkDialog().textContent.includes(outgoingBookmarkSpoiler) &&
    bookmarkDialog().textContent.includes(bookmarkFile), 'The bookmark displayed an outgoing spoiler or changed a literal attachment name');
  openOutgoingBookmark.click();
  await until(() => !bookmarkDialog() && document.activeElement === outRow(), 'Outgoing bookmark jumped to a same-ID incoming row');
  check(outRow().querySelector('button.chat-spoiler[aria-expanded="false"]')?.textContent === outgoingBookmarkSpoiler,
    'The outgoing original lost its hidden spoiler');
  bookmarkOpener.click();
  (await request(bookmarkLists, outgoingList + 1, [peerId, null])).resolve(mixedBookmarks);
  (await until(() => outgoingBookmarkRow()?.querySelector('.friends-bookmark-remove'), 'Missing outgoing bookmark removal')).click();
  (await request(bookmarkWrites, outWrite + 1, [peerId, sameIdOutgoing.messageId, false, 'outgoing']))
    .resolve({ status:'updated', bookmarked:false });
  await until(() => !outgoingBookmarkRow() && bookmarkDialog()?.textContent.includes(olderBookmarkLabel),
    'Removing an outgoing bookmark affected an incoming bookmark with the same ID');
  (await until(() => bookmarkDialogControl('Закрыть'), 'Missing private bookmark close after outgoing removal')).click();
  await until(() => !bookmarkDialog() && document.activeElement === bookmarkOpener, 'Bookmark dialog did not restore focus');

  const distantBookmark = { ...history('f', 'Synthetic distant bookmark').items[0], bookmarked:true,
    replyTo:{ messageId:earlierOriginal.messageId, direction:'incoming', status:'available', preview:'Earlier quote' } };
  const distantList = bookmarkLists.length;
  const distantOpen = opens.length;
  bookmarkOpener.click();
  (await request(bookmarkLists, distantList, [peerId, null])).resolve({ status:'ready', items:[distantBookmark], nextCursor:null });
  (await until(() => bookmarkDialogControl(openBookmarkLabel), 'The distant bookmark could not be selected')).click();
  for (let page = 0; page < 4; page++) {
    (await request(opens, distantOpen + page, [peerId, 'bookmark-scan-cursor-' + page])).resolve({ status:'ready', peerId,
      items:[], nextCursor:'bookmark-scan-cursor-' + (page + 1) });
  }
  await until(() => shown('Чтобы найти выбранное сообщение, загрузите более раннюю историю.'),
    'Bounded bookmark scan did not offer manual continuation');
  check(opens.length === distantOpen + 4, 'Bookmark automatically loaded beyond its page budget');
  await click(labels.more);
  (await request(opens, distantOpen + 4, [peerId, 'bookmark-scan-cursor-4'])).resolve({ status:'ready', peerId,
    items:[distantBookmark], nextCursor:'earlier-quote-cursor' });
  await until(() => document.activeElement?.matches('.friends-conversations-messages li') &&
    document.activeElement.textContent.includes(distantBookmark.text), 'Manual continuation lost the selected bookmark target');

  const quoteOpen = opens.length;
  const marksBeforeQuote = marks.length;
  const earlierQuote = document.activeElement.querySelector('button[aria-label="К исходному сообщению"]');
  check(earlierQuote, 'An available quote on a later page was inert');
  earlierQuote.click();
  (await request(opens, quoteOpen, [peerId, 'earlier-quote-cursor'])).resolve({ status:'ready', peerId,
    items:[{ ...sameIdOutgoing, messageId:earlierOriginal.messageId }], nextCursor:'earlier-original-cursor' });
  (await request(opens, quoteOpen + 1, [peerId, 'earlier-original-cursor'])).resolve({ status:'ready', peerId,
    items:[earlierOriginal], nextCursor:null, unreadFrom:earlierOriginal.sequence, readToken:'quote-unused-read-token' });
  await until(() => document.activeElement?.matches('li:not(.friends-outgoing-message)') &&
    document.activeElement.textContent.includes(earlierOriginal.text), 'Quote navigation did not focus the original across pages');
  check(exactDraft('Retained bookmark fixture draft') && shown(savedBookmark.text) && marks.length === marksBeforeQuote,
    'Quote navigation reset the draft, replaced history, or acknowledged newly loaded unread messages');

  await enterFriends([]);
  const bookmarkArchiveList = lists.length;
  const bookmarkArchiveRead = reads.length;
  await openPeers(bookmarkArchiveList, [secondPeer]);
  await click(secondPeer);
  (await request(reads, bookmarkArchiveRead, [secondPeer, null])).resolve(history('c', olderBookmark.text));
  const delayedBookmarkList = bookmarkLists.length;
  await click(bookmarksLabel);
  const delayedBookmarks = await request(bookmarkLists, delayedBookmarkList, [secondPeer, null]);
  window.dispatchEvent(new Event('blur'));
  await until(() => !bookmarkDialog() && !shown(olderBookmarkLabel), 'Blur retained an archived bookmark view');
  delayedBookmarks.resolve({ status:'ready', items:[olderBookmark], nextCursor:null });
  await delay(70);
  check(!bookmarkDialog() && !shown(olderBookmarkLabel), 'Late bookmark read exposed archived history after blur');

  await enterFriends([]);
  const delayedArchivePage = reads.length;
  await openPeers(lists.length, [secondPeer]);
  await click(secondPeer);
  (await request(reads, delayedArchivePage, [secondPeer, null])).resolve(history('c', olderBookmark.text, 'archive-bookmark-earlier'));
  const archiveBookmarkList = bookmarkLists.length;
  await click(bookmarksLabel);
  (await request(bookmarkLists, archiveBookmarkList, [secondPeer, null])).resolve({ status:'ready', items:[distantBookmark], nextCursor:null });
  (await until(() => bookmarkDialogControl(openBookmarkLabel), 'Archived bookmark did not offer navigation')).click();
  const lateArchivedPage = await request(reads, delayedArchivePage + 1, [secondPeer, 'archive-bookmark-earlier']);
  window.dispatchEvent(new Event('blur'));
  await until(() => !bookmarkDialog() && !shown(olderBookmarkLabel), 'Blur retained history while a bookmark page was in flight');
  lateArchivedPage.resolve({ status:'ready', items:[distantBookmark], nextCursor:null });
  await delay(70);
  check(!shown(distantBookmark.text) && !bookmarkDialog(), 'Late bookmark navigation restored private history');

  const notificationReads = [];
  const notificationWrites = [];
  const receiptPreferenceReads = [];
  const receiptPreferenceWrites = [];
  window.desktop.getFriendsReadReceiptPreferences = (...args) => deferred(receiptPreferenceReads, args);
  window.desktop.setFriendsReadReceiptPreferences = (...args) => deferred(receiptPreferenceWrites, args);
  window.desktop.getFriendsNotificationPreferences = (...args) => deferred(notificationReads, args);
  window.desktop.setFriendsNotificationPreferences = (...args) => deferred(notificationWrites, args);
  const notificationDialog = () => profile()?.querySelector('dialog.friends-notification-preferences[open]');
  const notificationControls = () => [...(notificationDialog()?.querySelectorAll('select') ?? [])];
  const receiptPreference = () => notificationDialog()?.querySelector('.friends-read-receipt-mode');
  function selectReceiptPreference(mode) {
    const control = receiptPreference();
    control.value = mode;
    control.dispatchEvent(new Event('change', { bubbles:true }));
  }
  const notificationButton = label => [...(notificationDialog()?.querySelectorAll('button') ?? [])]
    .find(control => control.textContent.trim() === label);
  function selectNotification(index, value) {
    const control = notificationControls()[index];
    control.value = value;
    control.dispatchEvent(new Event('change', { bubbles:true }));
  }
  const globalNotification = { mode:'all', preview:'generic', muteUntilMs:null };
  const inheritedNotification = { mode:'inherit', preview:'inherit', muteUntilMs:null };
  const effectiveNotification = { mode:'silent', preview:'name', muteUntilMs:null };
  const globalNotificationLabel = 'Личные уведомления';
  const peerNotificationLabel = 'Уведомления диалога';

  showPage('profile');
  const globalNotificationOpener = await until(() => button(globalNotificationLabel), 'Missing global notification settings');
  globalNotificationOpener.click();
  (await request(notificationReads, 0, [null])).resolve({
    status:'ready', preferences:{ ...globalNotification, muteUntilMs:Date.now() + 1200 },
  });
  (await request(receiptPreferenceReads, 0, [null])).resolve({ status:'ready', mode:'on', effective:true });
  await until(() => notificationControls().length === 4 && receiptPreference()?.value === 'on', 'Global receipt preference did not show default On');
  check(receiptPreference().options.length === 2 && !receiptPreference().querySelector('option[value=inherit]') &&
    receiptPreferenceWrites.length === 0, 'Global receipt preference inherited or wrote on entry');
  check(notificationControls()[0].value === 'all' && notificationControls()[1].value === 'generic' &&
    !notificationControls()[0].querySelector('option[value=inherit]') && notificationButton('Сохранить').disabled &&
    notificationWrites.length === 0, 'Global notification dialog wrote settings on entry or exposed a per-peer choice');
  check(notificationDialog().textContent.includes('Уведомления отключены до'), 'Active mute deadline was missing');
  await until(() => !notificationDialog()?.textContent.includes('Уведомления отключены до'),
    'An elapsed mute deadline stayed visible in the open dialog');
  selectNotification(0, 'silent');
  selectNotification(2, 'hour');
  receiptPreference().focus();
  selectReceiptPreference('off');
  (await request(receiptPreferenceWrites, 0, [null, 'off'])).resolve({ status:'unavailable' });
  await until(() => receiptPreference()?.value === 'on' &&
    notificationDialog()?.textContent.includes('Не удалось сохранить настройку квитанций.'),
    'Failed receipt update lost the confirmed setting or hid the error');
  check(document.activeElement === receiptPreference(), 'Failed read-receipt update lost focus on its exact control');
  check(notificationControls()[0].value === 'silent' && notificationControls()[2].value === 'hour' &&
    notificationWrites.length === 0, 'Receipt setting applied or reset unsaved notification options');
  selectReceiptPreference('off');
  (await request(receiptPreferenceWrites, 1, [null, 'off'])).resolve({ status:'updated', mode:'off', effective:false });
  await until(() => receiptPreference()?.value === 'off', 'Global receipt update did not display its result');
  check(document.activeElement === receiptPreference(), 'Successful read-receipt update lost focus on its exact control');
  (await until(() => !notificationButton('Сохранить')?.disabled && notificationButton('Сохранить'),
    'Global notification settings did not allow explicit save')).click();
  (await request(notificationWrites, 0, [null, 'silent', 'generic', 'hour'])).resolve({ status:'unavailable' });
  await until(() => notificationDialog()?.textContent.includes('Не удалось сохранить настройки уведомлений.') &&
    notificationControls()[2].value === 'hour', 'Failed save lost selected settings or omitted retry');
  check(document.activeElement === notificationDialog()?.querySelector('.modal-error[role="alert"]'),
    'Failed notification save did not focus the exact error');
  notificationButton('Сохранить').click();
  (await request(notificationWrites, 1, [null, 'silent', 'generic', 'hour'])).resolve({
    status:'updated', preferences: { ...globalNotification, mode:'silent', muteUntilMs:Date.now() + 3_600_000 },
  });
  await until(() => !notificationDialog() && document.activeElement === globalNotificationOpener,
    'Global notification save did not restore the profile control');

  await enterFriends([{ peerId }]);
  const notificationOpen = opens.length;
  await click(peerId);
  (await request(opens, notificationOpen, [peerId, null])).resolve({
    ...history('a', 'Synthetic notification settings history'), peerId, draft:'Notification fixture draft', draftToken:'notice-draft',
  });
  await click(peerNotificationLabel);
  (await request(notificationReads, 1, [peerId])).resolve({
    status:'ready', preferences:inheritedNotification, effective:effectiveNotification,
  });
  await until(() => notificationControls()[0]?.value === 'inherit' &&
    notificationDialog()?.textContent.includes('Действующий режим: Без звука'), 'Peer notification settings omitted inheritance or effective mode');
  (await request(receiptPreferenceReads, 1, [peerId])).resolve({ status:'ready', mode:'inherit', effective:false });
  await until(() => receiptPreference()?.value === 'inherit' &&
    notificationDialog()?.textContent.includes('Общая настройка квитанций: Выключены'), 'Peer default did not show the effective global receipt preference');
  check(receiptPreference().options.length === 3 && receiptPreferenceWrites.length === 2, 'Peer inheritance wrote a preference on entry');
  const originalReceiptLanguage = window.desktop.getLanguage;
  window.desktop.getLanguage = async () => 'en';
  await initializeLanguage();
  await until(() => notificationDialog()?.textContent.includes('Global read receipt setting: Off') &&
    receiptPreference()?.selectedOptions[0].textContent === 'Inherit', 'Receipt settings did not localize into English');
  window.desktop.getLanguage = originalReceiptLanguage;
  await initializeLanguage();
  await until(() => notificationDialog()?.textContent.includes('Общая настройка квитанций: Выключены'), 'Receipt settings did not restore Russian');
  selectNotification(1, 'full');
  selectReceiptPreference('on');
  (await request(receiptPreferenceWrites, 2, [peerId, 'on'])).resolve({ status:'updated', mode:'on', effective:true });
  await until(() => receiptPreference()?.value === 'on' && !notificationDialog()?.textContent.includes('Общая настройка квитанций:'),
    'Per-peer receipt override did not update');
  check(notificationControls()[1].value === 'full' && exactDraft('Notification fixture draft') && notificationWrites.length === 2,
    'Peer receipt setting changed or saved unrelated preferences or the conversation draft');
  selectReceiptPreference('inherit');
  (await request(receiptPreferenceWrites, 3, [peerId, 'inherit'])).resolve({ status:'updated', mode:'inherit', effective:false });
  await until(() => receiptPreference()?.value === 'inherit', 'Restoring global receipt inheritance did not apply');
  notificationButton('Сохранить').click();
  (await request(notificationWrites, 2, [peerId, 'inherit', 'full', 'keep'])).resolve({
    status:'updated', preferences: { ...inheritedNotification, preview:'full' }, effective: { ...effectiveNotification, preview:'full' },
  });
  await until(() => !notificationDialog() && exactDraft('Notification fixture draft') && shown('Synthetic notification settings history'),
    'Setting notifications changed the current history or draft');
  await click(peerNotificationLabel);
  const lateNotification = await request(notificationReads, 2, [peerId]);
  window.dispatchEvent(new Event('blur'));
  await until(() => !notificationDialog() && !draftEditor(), 'Blur left the notification settings or draft open');
  lateNotification.resolve({ status:'ready', preferences:inheritedNotification, effective:effectiveNotification });
  await delay(70);
  check(!notificationDialog() && !draftEditor() && notificationWrites.length === 3,
    'Late notification preferences reopened a protected view');
  check(receiptPreferenceReads.length === 2 && receiptPreferenceWrites.length === 4,
    'A late notification response queried or updated receipt preferences');

  await enterFriends([{ peerId }]);
  const receiptLockOpen = opens.length;
  await click(peerId);
  (await request(opens, receiptLockOpen, [peerId, null])).resolve({
    ...history('e', 'Receipt preferences lock fixture'), peerId, draft:'Receipt protected draft', draftToken:'receipt-lock-draft',
  });
  await click(peerNotificationLabel);
  (await request(notificationReads, 3, [peerId])).resolve({
    status:'ready', preferences:inheritedNotification, effective:effectiveNotification,
  });
  (await request(receiptPreferenceReads, 2, [peerId])).resolve({ status:'ready', mode:'inherit', effective:false });
  await until(receiptPreference, 'Receipt preferences lock fixture did not open');
  selectReceiptPreference('off');
  const lockedReceiptWrite = await request(receiptPreferenceWrites, 4, [peerId, 'off']);
  for (const listener of listeners) listener();
  await until(() => !notificationDialog() && !draftEditor(), 'Privacy clear left receipt preferences and draft visible');
  lockedReceiptWrite.resolve({ status:'updated', mode:'off', effective:false });
  await delay(40);
  check(!notificationDialog() && !shown('Receipt protected draft') && notificationWrites.length === 3 &&
    receiptPreferenceWrites.length === 5, 'Late receipt result reopened a protected setting or changed other preferences');
  showPage('profile');
  await click(globalNotificationLabel);
  (await request(notificationReads, 4, [null])).resolve({ status:'unavailable' });
  (await request(receiptPreferenceReads, 3, [null])).resolve({ status:'ready', mode:'on', effective:true });
  const retryNotificationLoad = await until(() => !notificationButton('Повторить')?.disabled && notificationButton('Повторить'),
    'Failed notification load had no enabled retry');
  retryNotificationLoad.focus();
  retryNotificationLoad.click();
  (await request(notificationReads, 5, [null])).resolve({ status:'ready', preferences:globalNotification });
  await until(() => notificationControls()[0]?.value === 'all', 'Notification retry did not reload preferences');
  check(document.activeElement === notificationControls()[0],
    'Successful notification retry did not focus the first setting after removing Retry');
  notificationDialog().dispatchEvent(new Event('cancel', { cancelable:true }));
  await until(() => !notificationDialog(), 'Notification retry dialog did not close');
  delete window.desktop.getFriendsReadReceiptPreferences;
  delete window.desktop.setFriendsReadReceiptPreferences;

  const relationshipReads = [];
  const relationshipChanges = [];
  const blockedPages = [];
  window.desktop.getFriendsRelationship = (...args) => deferred(relationshipReads, args);
  window.desktop.changeFriendsRelationship = (...args) => deferred(relationshipChanges, args);
  window.desktop.listFriendsBlocked = (...args) => deferred(blockedPages, args);
  const relationshipDialog = () => profile()?.querySelector('dialog.friends-relationship-dialog[open]');
  const relationshipButton = label => [...(relationshipDialog()?.querySelectorAll('button') ?? [])]
    .find(control => control.textContent.trim() === label && !control.disabled);
  const blockLabel = 'Заблокировать контакт';
  const unblockLabel = 'Разблокировать контакт';

  await enterFriends([{ peerId }, { peerId:secondPeer }]);
  const relationshipOpen = opens.length;
  await click(peerId);
  (await request(opens, relationshipOpen, [peerId, null])).resolve({
    ...history('a', 'Synthetic history before block'), peerId,
  });
  await click(blockLabel);
  (await request(relationshipReads, 0, [peerId])).resolve({ status:'ready', relationship:'friends', token:'cancel-fixture' });
  (await until(() => relationshipButton('Отмена'), 'Block confirmation had no cancel')).click();
  await until(() => !relationshipDialog() && button(blockLabel) === document.activeElement, 'Cancel did not restore block focus');
  check(relationshipChanges.length === 0, 'Cancel attempted to mutate the relationship');
  await click(blockLabel);
  (await request(relationshipReads, 1, [peerId])).resolve({ status:'ready', relationship:'friends', token:'block-fixture' });
  const afterBlockContacts = contacts.length;
  (await until(() => relationshipButton('Подтвердить'), 'Block confirmation did not authorize the action')).click();
  (await request(relationshipChanges, 0, [peerId, 'block', 'block-fixture'])).resolve({ status:'updated' });
  (await request(contacts, afterBlockContacts, [null])).resolve({ status:'ready', rows:[{ peerId:secondPeer }], nextCursor:null });
  await until(() => !relationshipDialog() && button(shortId(secondPeer)) && !shown('Synthetic history before block'),
    'Blocking did not close the confirmed conversation and refresh contacts');
  await click(secondPeer);
  (await request(opens, relationshipOpen + 1, [secondPeer, null])).resolve({
    ...history('c', 'Synthetic second relationship'), peerId:secondPeer,
  });
  await until(() => shown('Synthetic second relationship'), 'The unrelated conversation did not open');
  check(!relationshipDialog() && relationshipReads.length === 2, 'Previous confirmation reopened on the next peer');

  showPage('blocked');
  (await request(blockedPages, 0, [null])).resolve({ status:'ready', rows:[{ peerId }], nextCursor:null });
  await click(unblockLabel);
  (await request(relationshipReads, 2, [peerId])).resolve({ status:'ready', relationship:'blocked', token:'unblock-fixture' });
  (await until(() => relationshipButton('Подтвердить'), 'Unblock action lacked confirmation')).click();
  (await request(relationshipChanges, 1, [peerId, 'unblock', 'unblock-fixture'])).resolve({ status:'updated' });
  (await request(blockedPages, 1, [null])).resolve({ status:'ready', rows:[], nextCursor:null });
  await until(() => !relationshipDialog() && shown('Нет заблокированных контактов.'), 'Unblock did not refresh the blocked list');

  const conversationSends = [];
  const alternateLists = [];
  const alternateRequests = [];
  const invitationLists = [];
  const invitationAccepts = [];
  const deliveryReads = [];
  window.desktop.sendFriendsConversation = (...args) => deferred(conversationSends, args);
  window.desktop.listFriendsAlternateDevices = (...args) => deferred(alternateLists, args);
  window.desktop.requestFriendsAlternateDevice = (...args) => deferred(alternateRequests, args);
  window.desktop.listFriendsAlternateInvitations = (...args) => deferred(invitationLists, args);
  window.desktop.acceptFriendsAlternateInvitation = (...args) => deferred(invitationAccepts, args);
  window.desktop.readFriendsDeliveryStatuses = (...args) => deferred(deliveryReads, args);
  const originalTimeout = window.setTimeout;
  window.setTimeout = (callback, ms, ...args) => originalTimeout(callback, ms === 3000 ? 35 : ms, ...args);
  const queuedNotice = 'Сообщение добавлено в очередь.';
  const c2DraftToken = 'c2-durable-draft';
  const c2Original = 'Первый **текст**';
  const c2Replacement = 'Новый черновик';
  const c2SendToken = 'c2-send-first';
  const c2NextToken = 'c2-send-second';
  const c2ThirdToken = 'c2-send-third';
  const deliveryToken = 'c2-delivery-token';
  const oldPendingId = '7'.repeat(64);
  const queueRejection = 'Не удалось добавить сообщение в очередь.';
  function sendEnter(options = {}) {
    const event = new KeyboardEvent('keydown', { key:'Enter', bubbles:true, cancelable:true, ...options });
    draftEditor().dispatchEvent(event);
    return event.defaultPrevented;
  }

  await enterFriends([{ peerId }]);
  const sendOpen = opens.length;
  await click(peerId);
  const firstMessage = history('c', 'Incoming message with send available');
  const privateGif = 'https://media.example.invalid/private.gif';
  const formattedIncoming = { ...history('8', ['**Private bold** and \`literal code\`', privateGif, '<img alt="raw input">'].join(String.fromCharCode(10))).items[0],
    replyTo:{ messageId:'6'.repeat(64), direction:'outgoing', status:'unavailable', preview:'Removed text must remain private' } };
  const confirmedOutgoing = { messageId: firstMessage.items[0].messageId, text: 'Previously delivered text', direction:'outgoing',
    deliveryStatus:'device-delivered', sequence:null, sentAtMs: Date.now() - 5000 };
  const pendingOutgoing = { ...confirmedOutgoing, messageId: oldPendingId, text: 'Waiting for a device', deliveryStatus:'queued', waitingForDevices:true,
    replyTo:{ messageId:firstMessage.items[0].messageId, direction:'incoming', status:'available',
      preview:'Incoming message ||hidden quote||' } };
  (await request(opens, sendOpen, [peerId, null])).resolve({
    ...firstMessage, items: [pendingOutgoing, confirmedOutgoing, ...firstMessage.items, formattedIncoming], peerId,
    draft:c2Original, draftToken:c2DraftToken, sendToken:c2SendToken, deliveryToken,
  });
  await until(() => exactDraft(c2Original) && button('Отправить'), 'Confirmed send capability did not expose the real composer');
  const messages = () => profile().querySelector('.friends-conversations-messages');
  const formattedRow = [...messages().querySelectorAll('li')].find(row => row.textContent.includes('Private bold'));
  check(formattedRow?.querySelector('strong')?.textContent === 'Private bold' &&
    formattedRow.querySelector('code')?.textContent === 'literal code' &&
    formattedRow.querySelector('a')?.getAttribute('href') === privateGif &&
    formattedRow.querySelector('a')?.rel.includes('noreferrer') &&
    !formattedRow.querySelector('img,video') && formattedRow.textContent.includes('<img alt="raw input">'),
    'Personal history did not reuse formatting safely or tried to load remote media');
  const jumpToQuote = messages().querySelector('button[aria-label="К исходному сообщению"]');
  check(jumpToQuote && !jumpToQuote.textContent.includes('hidden quote') &&
    formattedRow.textContent.includes('Исходное сообщение уже недоступно.') &&
    !formattedRow.textContent.includes('Removed text must remain private'),
    'The private quote exposed hidden text or enabled a missing target');
  jumpToQuote.click();
  check(document.activeElement.textContent.includes(firstMessage.items[0].text) &&
    !document.activeElement.classList.contains('friends-outgoing-message'),
    'Reply navigation followed a colliding message from the wrong direction');
  const deliveredButton = messages().querySelector('[aria-label="Доставлено"]');
  check(deliveredButton && messages().textContent.includes(firstMessage.items[0].text) &&
    messages().querySelectorAll('.friends-outgoing-message').length === 2 &&
    !deliveredButton.closest('li').querySelector('.friends-message-remove'),
    'The mixed timeline conflated message IDs or exposed incoming-only actions on an outgoing row');
  deliveredButton.focus();
  deliveredButton.click();
  const statusDialog = () => document.querySelector('dialog[open][aria-label="Статус сообщения"]');
  await until(() => statusDialog()?.querySelector('[aria-current="step"]')?.textContent.includes('Доставлено'),
    'The status dialog did not select authenticated device delivery');
  check(statusDialog().querySelectorAll('.friends-delivery-steps > li').length === 4 &&
    statusDialog().querySelector('.friends-delivery-next')?.textContent.includes('Что дальше'),
    'Delivery status did not show one four-step legend and a next action');
  check(statusDialog().querySelector('.is-future')?.textContent.includes('Прочитано'),
    'Transport delivery was mistaken for a read receipt');
  check(!statusDialog().textContent.includes('Открыть узлы'), 'A delivered message offered route setup');
  statusDialog().dispatchEvent(new Event('cancel', { bubbles:true, cancelable:true }));
  await until(() => !statusDialog() && document.activeElement === deliveredButton,
    'Escape/cancel did not close status and restore indicator focus');
  const pendingButton = messages().querySelector('[aria-label="Ожидает подготовки к отправке"]');
  pendingButton.focus();
  pendingButton.click();
  const poll = await request(deliveryReads, 0, [peerId, deliveryToken, [oldPendingId]]);
  check(statusDialog()?.querySelector('[aria-current="step"]')?.textContent.includes('нужные ключи и разрешения'),
    'A durable but unstaged message did not explain the wait');
  poll.resolve({ status:'ready', items:[{ messageId:oldPendingId, deliveryStatus:'relay-accepted', relayStorage:'volatile' }] });
  await until(() => statusDialog()?.querySelector('[aria-current="step"]')?.textContent.includes('Принято узлом'),
    'An open status dialog did not update from the Relay confirmation');
  (await request(deliveryReads, 1, [peerId, deliveryToken, [oldPendingId]])).resolve({
    status:'ready', items:[{ messageId:oldPendingId, deliveryStatus:'delivery-uncertain', relayWasAccepted:true, relayStorage:'volatile' }],
  });
  const laterPoll = await request(deliveryReads, 2, [peerId, deliveryToken, [oldPendingId]]);
  check(statusDialog()?.querySelector('[aria-current="step"]')?.textContent.includes('Доставка не подтверждена') &&
    statusDialog()?.querySelectorAll('.friends-delivery-steps > li').length === 4 &&
    statusDialog()?.querySelector('.friends-delivery-exception[aria-current="step"]') &&
    statusDialog()?.querySelector('[data-delivery-status="relay-accepted"]:not(.is-future)')?.textContent.includes('временном хранении') &&
    !pendingButton.closest('li').textContent.includes('Повторить отправку'),
    'A closed route did not report uncertainty with retained Relay evidence and no resend');
  laterPoll.resolve({ status:'ready', items:[{ messageId:oldPendingId, deliveryStatus:'relay-accepted', relayStorage:'volatile' }] });
  await delay(50);
  check(deliveryReads.length === 3, 'Closed delivery continued ordinary active polling');
  publishDirectoryChange();
  const stoppedPoll = await request(deliveryReads, 3, [peerId, deliveryToken, [oldPendingId]]);
  check(statusDialog()?.querySelector('[aria-current="step"]')?.textContent.includes('Доставка не подтверждена'),
    'An older acceptance update reopened a closed delivery verdict');
  stoppedPoll.resolve({ status:'none' });
  await delay(50);
  check(deliveryReads.length === 4, 'An unavailable delivery scope kept polling');
  publishDirectoryChange();
  (await request(deliveryReads, 4, [peerId, deliveryToken, [oldPendingId]])).resolve({
    status:'ready', items:[{ messageId:oldPendingId, deliveryStatus:'device-delivered' }],
  });
  await until(() => statusDialog()?.querySelector('[aria-current="step"]')?.textContent.includes('Доставлено'),
    'An authenticated device receipt did not supersede Relay acceptance');
  check(statusDialog().querySelector('.is-future')?.textContent.includes('Прочитано'),
    'Device delivery was mistaken for a read receipt');
  applyTheme(defaultTheme);
  await until(() => pendingButton.dataset.deliveryStatus === 'device-delivered' &&
    getComputedStyle(pendingButton.querySelector('svg')).color === getComputedStyle(deliveredButton.querySelector('svg')).color,
    'The updated device receipt did not use the delivered indicator');
  statusDialog().querySelector('button[aria-label="Закрыть"]').click();
  await until(() => !statusDialog() && document.activeElement === pendingButton,
    'Live status changes replaced the button or lost focus');
  await delay(90);
  check(opens.length === sendOpen + 1 && deliveryReads.length === 5 && exactDraft(c2Original),
    'Updating delivery reopened the conversation, reset the draft, or kept polling terminal rows');
  check(!sendEnter({ shiftKey:true }) && !sendEnter({ isComposing:true }) && conversationSends.length === 0,
    'Shift+Enter or the IME sent an unfinished draft');

  const draftCountBeforeSend = draftSaves.length;
  check(sendEnter(), 'Composer did not prevent an Enter newline when sending');
  const rejected = await request(conversationSends, 0, [peerId, c2Original, c2SendToken]);
  check(sendEnter({ repeat:true }) && conversationSends.length === 1 && draftEditor().value === c2Original,
    'Repeated Enter duplicated a request or erased the pending draft');
  rejected.resolve({ status:'unavailable' });
  await until(() => exactDraft(c2Original) && shown(queueRejection), 'A rejected queue operation erased the draft or hid its failure');
  check(draftSaves.length === draftCountBeforeSend, 'A rejected send changed the persisted draft');

  await click('Отправить');
  (await request(conversationSends, 1, [peerId, c2Original, c2SendToken])).resolve({ status:'signal-recovery-required' });
  const recoveryNotice = 'Клиент не получил квитанцию первого защищённого сообщения.';
  await until(() => exactDraft(c2Original) && draftEditor().closest('form').querySelector('[role="alert"]')
    ?.textContent.includes(recoveryNotice), 'Expired initial packet did not announce recovery or preserve the composer text');
  check(conversationSends.length === 2 && draftSaves.length === draftCountBeforeSend && !shown(queuedNotice),
    'Required Signal recovery retried automatically, changed the stored draft, or reported a queued send');

  const alternateTitle = 'Подключить другое устройство';
  const alternateDialog = () => document.querySelector('dialog[open][aria-label="' + alternateTitle + '"]');
  const alternateButton = label => [...(alternateDialog()?.querySelectorAll('button') ?? [])]
    .find(element => element.textContent.trim() === label && !element.disabled);
  const devices = [{ token:'private-alternate-one', label:'Устройство 1' },
    { token:'private-alternate-two', label:'Устройство 2 <img src=x>' }];
  check(alternateLists.length === 0 && alternateRequests.length === 0, 'Recovery implicitly looked up or requested a different device');
  const inlineAlternate = draftEditor().closest('form').querySelector('button[aria-haspopup="dialog"]');
  check(inlineAlternate?.textContent.trim() === alternateTitle, 'Recovery did not offer alternate device from composer');
  inlineAlternate.focus();
  inlineAlternate.click();
  (await request(alternateLists, 0, [peerId, c2SendToken])).resolve({ status:'ready', devices });
  await until(() => alternateDialog()?.querySelectorAll('select option').length === 3, 'Alternate device labels failed to render');
  check(!alternateDialog().outerHTML.includes(devices[0].token) && !alternateDialog().outerHTML.includes(devices[1].token) &&
    !alternateDialog().querySelector('img') && alternateDialog().textContent.includes(devices[1].label),
    'Choice leaked candidate capabilities or interpreted a device label');
  check(!alternateButton('Запросить подключение'), 'A device was selected by default');
  const alternateActions = [...alternateDialog().querySelectorAll('.modal-actions button')].map(node => node.getBoundingClientRect());
  check(alternateActions.length === 2 && alternateActions.every(rect => rect.height >= 42) &&
    Math.abs(alternateActions[0].top + alternateActions[0].height / 2 -
      alternateActions[1].top - alternateActions[1].height / 2) < 1, 'Alternate dialog action geometry diverged');
  (await until(() => alternateButton('Подождать'), 'Missing wait choice')).click();
  await until(() => !alternateDialog() && document.activeElement === inlineAlternate, 'Wait did not restore inline focus');
  check(exactDraft(c2Original) && draftSaves.length === draftCountBeforeSend && alternateRequests.length === 0,
    'Wait requested a device or changed the draft');

  await click('Другое устройство');
  (await request(alternateLists, 1, [peerId, c2SendToken])).resolve({ status:'ready', devices });
  const alternateSelect = await until(() => alternateDialog()?.querySelector('select'), 'Conversation action did not expose choices');
  alternateSelect.value = '1';
  alternateSelect.dispatchEvent(new Event('change', { bubbles:true }));
  check(alternateRequests.length === 0, 'Selecting a device requested a connection before confirmation');
  (await until(() => alternateButton('Запросить подключение'), 'Missing explicit alternate request action')).click();
  (await request(alternateRequests, 0, [peerId, devices[1].token])).resolve({ status:'requested' });
  await until(() => alternateDialog()?.textContent.includes('Запрос добавлен. Нужно подтверждение собеседника.'),
    'Explicit request did not display pending confirmation');
  check(conversationSends.length === 2 && draftSaves.length === draftCountBeforeSend && exactDraft(c2Original),
    'Alternate request retried or rewrote the original message');
  alternateDialog().querySelector('button[aria-label="Закрыть"]').click();
  await until(() => !alternateDialog(), 'Requested state could not be dismissed');

  await click('Другое устройство');
  (await request(alternateLists, 2, [peerId, c2SendToken])).resolve({ status:'ready', devices:[] });
  await until(() => alternateDialog()?.textContent.includes('Сейчас нет доступных устройств для подключения.'),
    'Empty alternate list exposed a connection request');
  check(!alternateButton('Запросить подключение'), 'Empty list enabled a request');
  (await until(() => alternateButton('Подождать'), 'Empty alternate dialog could not be dismissed')).click();
  await until(() => !alternateDialog(), 'Empty alternate dialog stayed open');

  await click('Другое устройство');
  const lateChoices = await request(alternateLists, 3, [peerId, c2SendToken]);
  (await until(() => alternateButton('Подождать'), 'Pending alternate lookup could not be closed')).click();
  lateChoices.resolve({ status:'ready', devices:[{ token:'private-late-option', label:'Late device choice' }] });
  await delay(45);
  check(!alternateDialog() && !shown('Late device choice') && alternateRequests.length === 1, 'Closed dialog exposed a late choice');

  const invitationEntry = () => profile()?.querySelector('.friends-alternate-invitations');
  const invitationDialog = () => document.querySelector('dialog[open][aria-label="Запросы на подключение"]');
  const invitationButton = label => [...(invitationDialog()?.querySelectorAll('button') ?? [])]
    .find(element => element.textContent.trim() === label && !element.disabled);
  async function chooseInvitation(index) {
    const select = await until(() => invitationDialog()?.querySelector('select'), 'Missing incoming connection requests');
    select.value = String(index);
    select.dispatchEvent(new Event('change', { bubbles:true }));
  }
  const incomingProbe = await request(invitationLists, 0, [peerId, c2SendToken]);
  check(invitationAccepts.length === 0 && !invitationDialog(), 'Opening conversation implicitly acted on an invitation');
  invitationEntry().focus();
  invitationEntry().click();
  await until(invitationDialog, 'Incoming action did not open its own dialog');
  await delay(25);
  check(invitationLists.length === 1, 'Manual open raced the conversation invitation probe');
  const incomingChoices = [{ token:'private-invite', label:'••• <img src=x>' },
    { token:'private-retry', label:'••• CAFE0123', authorized:true }];
  incomingProbe.resolve({ status:'ready', items:incomingChoices });
  await until(() => invitationEntry()?.textContent.includes('(2)') && invitationDialog()?.querySelector('select'),
    'Read-only probe did not show the incoming count');
  check(!invitationDialog().querySelector('img') && !invitationDialog().outerHTML.includes('private-invite') &&
    !invitationDialog().outerHTML.includes('private-retry') && invitationDialog().textContent.includes(incomingChoices[0].label) &&
    !invitationButton('Подтвердить подключение') && invitationAccepts.length === 0,
    'Incoming list exposed a capability, interpreted a label, or enabled automatic acceptance');
  await chooseInvitation(0);
  check(invitationAccepts.length === 0, 'Selecting an invitation accepted it');
  (await until(() => invitationButton('Подтвердить подключение'), 'Missing explicit incoming approval action')).click();
  (await request(invitationAccepts, 0, [peerId, incomingChoices[0].token])).resolve({ status:'accepted' });
  await until(() => invitationDialog()?.textContent.includes('Запрос принят. Ожидаем подтверждения подключения.') &&
    invitationEntry()?.textContent.includes('(1)'), 'Approved invitation did not settle its count');
  invitationDialog().querySelector('button[aria-label="Закрыть"]').click();
  await until(() => !invitationDialog() && document.activeElement === invitationEntry(), 'Incoming dialog lost toolbar focus');

  invitationEntry().click();
  (await request(invitationLists, 1, [peerId, c2SendToken])).resolve({ status:'ready', items:[incomingChoices[1]] });
  await chooseInvitation(0);
  await until(() => invitationDialog()?.textContent.includes('Вы уже подтвердили этот запрос.'),
    'Previously approved invitation did not disclose its status');
  check(invitationAccepts.length === 1, 'Previously approved invitation retried without action');
  (await until(() => invitationButton('Повторить подключение'), 'Missing explicit retry for previous approval')).click();
  (await request(invitationAccepts, 1, [peerId, incomingChoices[1].token])).resolve({ status:'accepted' });
  await until(() => invitationDialog()?.textContent.includes('Запрос принят. Ожидаем подтверждения подключения.'), 'Explicit retry was not acknowledged');
  invitationDialog().querySelector('button[aria-label="Закрыть"]').click();
  await until(() => !invitationDialog(), 'Retry result could not be dismissed');
  check(exactDraft(c2Original) && conversationSends.length === 2 && draftSaves.length === draftCountBeforeSend &&
    alternateRequests.length === 1, 'Incoming approval changed draft or invoked the outgoing action');

  await click('Отправить');
  const firstQueued = await request(conversationSends, 2, [peerId, c2Original, c2SendToken]);
  (await saveDraft(c2Replacement, c2DraftToken)).resolve({ status:'saved' });
  firstQueued.resolve({ status:'queued', messageId:'e'.repeat(64), sendToken:c2NextToken });
  await until(() => shown(queuedNotice) && exactDraft(c2Replacement), 'Queue acknowledgement erased newer editor input');
  check(draftSaves.length === draftCountBeforeSend + 1, 'Acknowledging an old draft cleared a replacement on disk');
  check(!profile().querySelector('.friends-conversations-messages').textContent.includes(c2Original),
    'A queued message appeared as an authoritative timeline entry');

  check(sendEnter(), 'Composer lost Enter after send token renewal');
  (await request(conversationSends, 3, [peerId, c2Replacement, c2NextToken])).resolve({
    status:'queued', messageId:'f'.repeat(64), sendToken:c2ThirdToken,
    item:{ messageId:'f'.repeat(64), text:c2Replacement, direction:'outgoing', sequence:null, sentAtMs:Date.now(), deliveryStatus:'queued' },
  });
  (await request(draftSaves, draftCountBeforeSend + 1, [peerId, '', c2DraftToken])).resolve({ status:'saved' });
  await until(() => shown(queuedNotice) && exactDraft(''), 'Confirmed staging did not clear the matching draft');
  check(messages().querySelector('.friends-outgoing-message:last-child [aria-label="В очереди"]') &&
    messages().textContent.includes(c2Replacement), 'A confirmed durable row did not appear with the queued status');

  const hiddenText = 'Черновик перед блокировкой Windows';
  const staleDelivery = await request(deliveryReads, 5, [peerId, deliveryToken, ['f'.repeat(64)]]);
  (await saveDraft(hiddenText, c2DraftToken)).resolve({ status:'saved' });
  check(sendEnter(), 'Composer did not send after clearing an acknowledged draft');
  const staleSend = await request(conversationSends, 4, [peerId, hiddenText, c2ThirdToken]);
  for (const listener of listeners) listener();
  await until(() => !draftEditor(), 'Revocation left the active composer visible');
  staleSend.resolve({ status:'queued', messageId:'b'.repeat(64), sendToken:'stale-c2-token' });
  staleDelivery.resolve({ status:'ready', items:[{ messageId:'f'.repeat(64), deliveryStatus:'device-delivered' }] });
  await delay(70);
  check(!draftEditor() && !shown(queuedNotice) && !shown(hiddenText) && draftSaves.length === draftCountBeforeSend + 3 && deliveryReads.length === 6,
    'A stale queue result after revocation exposed data or mutated a later draft');

  await enterFriends([{ peerId }]);
  const lockConversation = opens.length;
  const lockInvitations = invitationLists.length;
  await click(peerId);
  const lockToken = 'incoming-lock-send-token';
  (await request(opens, lockConversation, [peerId, null])).resolve({
    ...firstMessage, peerId, draft:'Incoming lock fixture draft', draftToken:'incoming-lock-draft', sendToken:lockToken,
  });
  const lockList = await request(invitationLists, lockInvitations, [peerId, lockToken]);
  invitationEntry().click();
  lockList.resolve({ status:'ready', items:[{ token:'private-lock-invite', label:'Late approval fixture' }] });
  await chooseInvitation(0);
  (await until(() => invitationButton('Подтвердить подключение'), 'Missing approval before lock')).click();
  const lateApproval = await request(invitationAccepts, 2, [peerId, 'private-lock-invite']);
  for (const listener of listeners) listener();
  await until(() => !invitationDialog() && !draftEditor(), 'Privacy clear left invitation or draft visible');
  lateApproval.resolve({ status:'accepted' });
  await delay(40);
  check(!invitationDialog() && !shown('Запрос принят. Ожидаем подтверждения подключения.') && !shown('Late approval fixture'),
    'Late alternate approval leaked through the lock');

  const addressedTargets = [];
  const addressedSends = [];
  window.desktop.listFriendsAlternateSendTarget = (...args) => deferred(addressedTargets, args);
  window.desktop.sendFriendsAlternateText = (...args) => deferred(addressedSends, args);
  const addressedTitle = 'Отправить на другое устройство';
  const addressedButton = () => profile()?.querySelector('.friends-alternate-send');
  const addressedDialog = () => document.querySelector('dialog[open][aria-label="' + addressedTitle + '"]');
  const addressedAction = label => [...(addressedDialog()?.querySelectorAll('button') ?? [])]
    .find(node => node.textContent.trim() === label);
  const chooseAddressed = async () => {
    (await until(() => addressedButton() && !addressedButton().disabled && addressedButton(), 'Missing addressed send action')).click();
    await until(addressedDialog, 'Addressed send did not ask for confirmation');
  };
  const fixtureSend = 'ordinary-recovery-stays-valid';
  const fixtureDraft = 'addressed-draft-token';
  const addressDraft = 'Новое личное сообщение';
  const addressReplacement = 'Оставить новый черновик';
  const firstAddress = { status:'ready', label:'Устройство 8C21 <img src=x>', token:'private-addressed-one-shot' };
  const secondAddress = { ...firstAddress, token:'private-addressed-next' };

  await enterFriends([{ peerId }]);
  const addressedOpen = opens.length;
  await click(peerId);
  (await request(opens, addressedOpen, [peerId, null])).resolve({
    ...firstMessage, peerId, canReply:true, draft:addressDraft, draftToken:fixtureDraft, sendToken:fixtureSend,
  });
  (await request(addressedTargets, 0, [peerId, fixtureSend])).resolve({ status:'unavailable' });
  await until(() => exactDraft(addressDraft) && button('Отправить'), 'Ordinary send disappeared before alternate target became ready');
  check(!addressedButton() && addressedSends.length === 0, 'An unresolved or unavailable target enabled addressed sending');
  publishDirectoryChange();
  (await request(addressedTargets, 1, [peerId, fixtureSend])).resolve(firstAddress);
  await chooseAddressed();
  check(addressedSends.length === 0 && addressedDialog().textContent.includes(firstAddress.label) &&
    !addressedDialog().querySelector('img') && !document.body.innerHTML.includes(firstAddress.token),
    'Device confirmation sent prematurely or exposed nonpublic target data');
  (await until(() => addressedAction('Отмена'), 'Missing addressed send cancel')).click();
  await until(() => !addressedDialog() && document.activeElement === addressedButton(), 'Cancel did not restore addressed button focus');
  check(exactDraft(addressDraft) && addressedSends.length === 0, 'Cancelling addressed send changed or queued draft');
  messages().querySelector('[aria-label="Ответить"]').click();
  const cancelAddressedQuote = await until(() => profile()?.querySelector('button[aria-label="Отменить ответ"]'), 'Reply did not attach');
  check(!addressedButton(), 'Addressed action was available for a quoted reply');
  cancelAddressedQuote.click();
  await until(addressedButton, 'Cancelling a quote did not restore the addressed action');

  const ordinarySendIndex = conversationSends.length;
  check(sendEnter(), 'Ordinary Enter was lost while an alternate target was available');
  (await request(conversationSends, ordinarySendIndex, [peerId, addressDraft, fixtureSend])).resolve({
    status:'recovered', messageId:'a'.repeat(64), sendToken:fixtureSend,
  });
  await until(() => shown('Предыдущий ответ уже в очереди. Текущий текст остался в редакторе.'), 'Ordinary recovery was changed');
  check(exactDraft(addressDraft) && addressedSends.length === 0, 'Ordinary recovery auto-sent or erased draft');

  await chooseAddressed();
  addressedAction('Отправить').click();
  (await request(addressedSends, 0, [peerId, addressDraft, firstAddress.token])).resolve({ status:'unavailable' });
  await until(() => shown(queueRejection), 'Addressed failure did not reuse safe send feedback');
  check(exactDraft(addressDraft) && conversationSends.length === ordinarySendIndex + 1, 'Addressed failure fell back or erased draft');

  await chooseAddressed();
  addressedAction('Отправить').click();
  const acceptedAddressed = await request(addressedSends, 1, [peerId, addressDraft, firstAddress.token]);
  (await saveDraft(addressReplacement, fixtureDraft)).resolve({ status:'saved' });
  acceptedAddressed.resolve({ status:'queued', messageId:'b'.repeat(64), sendToken:fixtureSend });
  await until(() => shown(queuedNotice) && exactDraft(addressReplacement), 'Addressed receipt erased newer editor input');
  check(addressedTargets.length === 2, 'Addressed send renewed its choice while a newer draft remained');
  await chooseAddressed();
  addressedAction('Отправить').click();
  const queuedAddressed = await request(addressedSends, 2, [peerId, addressReplacement, firstAddress.token]);
  const clearedAddress = draftSaves.length;
  queuedAddressed.resolve({ status:'queued', messageId:'c'.repeat(64), sendToken:fixtureSend });
  const pendingDraftClear = await request(draftSaves, clearedAddress, [peerId, '', fixtureDraft]);
  await delay(30);
  check(addressedTargets.length === 2, 'Addressed send renewed its choice before the empty draft was durable');
  pendingDraftClear.resolve({ status:'saved' });
  await until(() => shown(queuedNotice) && exactDraft(''), 'Addressed success did not clear the submitted draft');
  (await request(addressedTargets, 2, [peerId, fixtureSend])).resolve(secondAddress);
  const lockedDraft = 'Адресный черновик перед блокировкой';
  (await saveDraft(lockedDraft, fixtureDraft)).resolve({ status:'saved' });
  await chooseAddressed();
  addressedAction('Отправить').click();
  const lateAddressedSend = await request(addressedSends, 3, [peerId, lockedDraft, secondAddress.token]);
  publishDirectoryChange();
  const lateAddressedRead = await request(addressedTargets, 3, [peerId, fixtureSend]);
  const beforePrivacyClear = draftSaves.length;
  for (const listener of listeners) listener();
  await until(() => !draftEditor() && !addressedButton(), 'Privacy clear left the addressed composer visible');
  lateAddressedSend.resolve({ status:'queued', messageId:'d'.repeat(64), sendToken:fixtureSend });
  lateAddressedRead.resolve({ ...firstAddress, label:'Late addressed target must stay private' });
  await delay(35);
  check(!addressedDialog() && !shown('Late addressed target must stay private') && !shown(lockedDraft) &&
    addressedSends.length === 4 && draftSaves.length === beforePrivacyClear &&
    conversationSends.length === ordinarySendIndex + 1, 'Late lookup or send result modified a protected draft after lock');
  delete window.desktop.listFriendsAlternateSendTarget;
  delete window.desktop.sendFriendsAlternateText;

  const standbyTargets = [];
  const standbySends = [];
  window.desktop.listFriendsStandbySendTarget = (...args) => deferred(standbyTargets, args);
  window.desktop.sendFriendsStandbyText = (...args) => deferred(standbySends, args);
  const standbyTitle = 'Отправить через резервный Relay';
  const standbyDraft = 'Тест отправки через резерв';
  const standbyOpen = opens.length;
  const standbySendToken = 'current-standby-conversation';
  const standbyDraftToken = 'current-standby-draft';
  const standbyOpaqueToken = 'private-standby-choice';
  const ordinaryBeforeStandby = conversationSends.length;
  const deliveryTimeout = window.setTimeout;
  window.setTimeout = (callback, ms, ...args) => deliveryTimeout(callback, ms === 1000 ? 50 : ms, ...args);
  await enterFriends([{ peerId }]);
  await click(peerId);
  (await request(opens, standbyOpen, [peerId, null])).resolve({
    ...firstMessage, peerId, draft:standbyDraft, draftToken:standbyDraftToken, sendToken:standbySendToken,
  });
  (await request(standbyTargets, 0, [peerId, standbySendToken])).resolve({ status:'unavailable' });
  check(!button(standbyTitle), 'An unavailable standby proof exposed a send action');
  (await request(standbyTargets, 1, [peerId, standbySendToken])).resolve({
    status:'ready', label:'backup.pawtalk.net:9443', token:standbyOpaqueToken,
  });
  window.setTimeout = deliveryTimeout;
  await until(() => button(standbyTitle) && exactDraft(standbyDraft), 'Backup Relay action did not become available');
  button(standbyTitle).click();
  const standbyDialog = () => document.querySelector('dialog[open][aria-label="' + standbyTitle + '"]');
  await until(standbyDialog, 'Backup Relay send did not open a confirmation');
  check(standbyDialog().textContent.includes('backup.pawtalk.net:9443') &&
    !document.body.innerHTML.includes(standbyOpaqueToken) && standbySends.length === 0,
    'Backup Relay confirmation did not show the checked destination or triggered an early send');
  [...standbyDialog().querySelectorAll('button')].find(node => node.textContent.trim() === 'Отправить').click();
  const pendingStandby = await request(standbySends, 0, [peerId, standbyDraft, standbyOpaqueToken]);
  const standbyDraftIndex = draftSaves.length;
  pendingStandby.resolve({ status:'queued', messageId:'e'.repeat(64), sendToken:standbySendToken });
  (await request(draftSaves, standbyDraftIndex, [peerId, '', standbyDraftToken])).resolve({ status:'saved' });
  await until(() => exactDraft('') && shown(queuedNotice), 'Backup Relay send did not clear the committed draft');
  check(conversationSends.length === ordinaryBeforeStandby && standbySends.length === 1,
    'Explicit Backup Relay send also invoked ordinary send');
  for (const listener of listeners) listener();
  await until(() => !draftEditor(), 'Backup Relay composer remained visible after privacy clear');
  delete window.desktop.listFriendsStandbySendTarget;
  delete window.desktop.sendFriendsStandbyText;

  const diagnosticReads = [];
  window.desktop.readFriendsRelayDiagnostics = (...args) => deferred(diagnosticReads, args);
  const diagnosticTitle = 'Диагностика доставки';
  const diagnosticButton = () => profile()?.querySelector('.friends-relay-diagnostics-open');
  const diagnosticDialog = () => document.querySelector('dialog[open][aria-label="' + diagnosticTitle + '"], dialog[open][aria-label="Delivery diagnostics"]');
  const diagnosticAction = label => [...(diagnosticDialog()?.querySelectorAll('.modal-actions button') ?? [])]
    .find(node => node.textContent.trim() === label && !node.disabled);
  const diagnosticValue = label => [...(diagnosticDialog()?.querySelectorAll('dl > div') ?? [])]
    .find(node => node.querySelector('dt')?.textContent === label)?.querySelector('dd')?.textContent;
  const diagnosticDraftToken = 'diagnostics-history-only-token';
  const diagnosticOrdinarySend = conversationSends.length;
  const diagnosticDraftSaves = draftSaves.length;

  await enterFriends([{ peerId }]);
  const diagnosticOpen = opens.length;
  await click(peerId);
  (await request(opens, diagnosticOpen, [peerId, null])).resolve({
    ...firstMessage, peerId, draft:'Черновик диагностики', draftToken:diagnosticDraftToken,
  });
  const openDiagnostic = await until(diagnosticButton, 'Diagnostics was unavailable in a ready history-only conversation');
  publishDirectoryChange();
  await delay(25);
  check(diagnosticReads.length === 0 && !button('Отправить'), 'Opening Friends or a directory event probed the Relay');
  openDiagnostic.click();
  const firstDiagnostic = await request(diagnosticReads, 0, [peerId, diagnosticDraftToken]);
  await until(() => diagnosticDialog()?.textContent.includes('Проверяем маршрут доставки…'), 'Diagnostic did not announce the active probe');
  check(!diagnosticAction('Обновить'), 'Diagnostic allowed overlapping network operations');
  firstDiagnostic.resolve({
    status:'ready', currentRoute:'https://verified.example <img src=x>', backupRoute:null, availability:'unverified', roundTripMs:null,
    pendingTexts:2, preparedPackets:7, issue:'consent-missing',
    newTextReadiness:{ primary:'unverified', standby:'unconfirmed', pairMatch:'unconfirmed', existing:'ambiguous' },
  });
  await until(() => diagnosticValue('Доступность Relay') === 'Не проверен', 'Unverified Relay status was absent');
  check(diagnosticValue('Резервный маршрут') === 'Не подтверждён' && diagnosticValue('Время ответа Relay') === 'Не измерено' &&
    diagnosticValue('Тексты в ожидании') === '2' && diagnosticValue('Подготовленные пакеты для устройств') === '7' &&
    diagnosticValue('Текущий маршрут') === 'https://verified.example <img src=x>' &&
    diagnosticValue('Ранее подготовленные отправки') === 'Есть отправка с неясным результатом' &&
    diagnosticDialog().textContent.includes('Для доставки нужно согласие устройств.') &&
    !diagnosticDialog().querySelector('a,img') && !diagnosticDialog().outerHTML.includes(diagnosticDraftToken),
    'Diagnostic conflated queue counts, fabricated a measurement, or exposed route markup or a token');
  publishDirectoryChange();
  await delay(25);
  check(diagnosticReads.length === 1, 'An open diagnostics dialog probed on unrelated activity');

  diagnosticAction('Обновить').click();
  (await request(diagnosticReads, 1, [peerId, diagnosticDraftToken])).resolve({
    status:'ready', currentRoute:'https://verified.example', backupRoute:'https://backup.example', availability:'reachable',
    roundTripMs:18, pendingTexts:0, preparedPackets:1,
    newTextReadiness:{ primary:'verified', standby:'locally-authorized', pairMatch:'same-device', existing:'prepared' },
  });
  await until(() => diagnosticValue('Время ответа Relay') === '18 мс', 'Measured authenticated response time was not displayed');
  check(diagnosticValue('Доступность Relay') === 'Доступен' && diagnosticValue('Резервный маршрут') === 'https://backup.example' &&
    diagnosticDialog().textContent.includes('Резерв разрешён для новых текстовых сообщений. Измерения относятся к текущему маршруту.') &&
    diagnosticValue('Проверка текущего Relay') === 'Подтверждён для проверенного устройства' &&
    diagnosticValue('Новый текст через резервный Relay') === 'Разрешён локально, доступность не проверена' &&
    diagnosticValue('Устройства двух маршрутов') === 'Одно и то же устройство' &&
    diagnosticValue('Ранее подготовленные отправки') === 'Сохранены на прежнем маршруте' &&
    diagnosticValue('Тексты в ожидании') === '0' && diagnosticValue('Подготовленные пакеты для устройств') === '1',
    'Diagnostic refresh failed to replace its snapshot');
  const originalDiagnosticLanguage = window.desktop.getLanguage;
  window.desktop.getLanguage = async () => 'en';
  await initializeLanguage();
  await until(() => diagnosticDialog()?.getAttribute('aria-label') === 'Delivery diagnostics' &&
    diagnosticValue('Relay response time') === '18 ms', 'Diagnostic enum or measurement was not localized into English');
  check(diagnosticValue('Relay availability') === 'Reachable' && diagnosticValue('Prepared device packets') === '1' &&
    diagnosticValue('Current Relay check') === 'Verified for the checked device' &&
    diagnosticValue('New text via backup Relay') === 'Locally authorized; reachability not checked' &&
    diagnosticValue('Devices on the two routes') === 'Same device' &&
    diagnosticValue('Earlier prepared sends') === 'Saved on their original route' &&
    diagnosticDialog().textContent.includes('The backup is authorized for new text messages. Measurements apply to the current route.'),
    'English diagnostics omitted meaningful labels');
  window.desktop.getLanguage = originalDiagnosticLanguage;
  await initializeLanguage();
  await until(() => diagnosticValue('Время ответа Relay') === '18 мс', 'Diagnostics did not return to Russian');
  const diagnosticActions = [...diagnosticDialog().querySelectorAll('.modal-actions button')].map(node => node.getBoundingClientRect());
  check(diagnosticActions.every(rect => rect.height >= 42) && Math.abs(
    diagnosticActions[0].top + diagnosticActions[0].height / 2 - diagnosticActions[1].top - diagnosticActions[1].height / 2) < 1,
    'Diagnostics footer diverged from shared action geometry');
  diagnosticAction('Обновить').click();
  const lateClosedDiagnostic = await request(diagnosticReads, 2, [peerId, diagnosticDraftToken]);
  diagnosticAction('Закрыть').click();
  await until(() => !diagnosticDialog() && document.activeElement === openDiagnostic, 'Dismissed diagnostic did not restore its toolbar focus');
  lateClosedDiagnostic.resolve({
    status:'ready', currentRoute:'closed diagnostic response', backupRoute:null, availability:'reachable', roundTripMs:22,
    pendingTexts:8, preparedPackets:1,
  });
  await delay(30);
  check(!diagnosticDialog() && !shown('closed diagnostic response') && conversationSends.length === diagnosticOrdinarySend &&
    draftSaves.length === diagnosticDraftSaves, 'Closing diagnostics leaked a late response or changed the queue/draft');

  showPage('profile');
  await enterFriends([{ peerId }]);
  const diagnosticSendOpen = opens.length;
  await click(peerId);
  const diagnosticDraft = 'Обычная отправка после диагностики';
  const noDeliveryRoute = 'Для этого контакта не выбран узел доставки. Черновик сохраняется на этом устройстве.';
  const diagnosticSendToken = 'diagnostic-test-ordinary-send';
  const newestDiagnosticDraftToken = 'diagnostic-newest-draft-token';
  (await request(opens, diagnosticSendOpen, [peerId, null])).resolve({
    ...firstMessage, peerId, draft:diagnosticDraft, draftToken:newestDiagnosticDraftToken, sendToken:diagnosticSendToken,
    deliveryRouteMissing:true,
  });
  const inlineDiagnostic = await until(diagnosticButton, 'Diagnostics was missing beside the draft without a Relay');
  const routeHint = () => document.getElementById(draftEditor()?.getAttribute('aria-describedby'));
  check(inlineDiagnostic.closest('.friends-draft-editor') && routeHint()?.textContent === noDeliveryRoute && exactDraft(diagnosticDraft) &&
    diagnosticReads.length === 3 && button('Отправить'), 'Missing selection hid the draft or Send, lacked accessible copy, or probed automatically');
  inlineDiagnostic.click();
  (await request(diagnosticReads, 3, [peerId, newestDiagnosticDraftToken])).resolve({ status:'unavailable' });
  await until(() => diagnosticDialog()?.textContent.includes('Не удалось проверить доставку.'), 'Unavailable probe status was missing');
  diagnosticAction('Закрыть').click();
  await until(() => !diagnosticDialog() && exactDraft(diagnosticDraft) && document.activeElement === inlineDiagnostic,
    'Closing diagnostics changed the ordinary send draft or lost inline focus');
  check(sendEnter(), 'Ordinary Enter was changed by diagnostics');
  (await request(conversationSends, diagnosticOrdinarySend, [peerId, diagnosticDraft, diagnosticSendToken])).resolve({
    status:'retry-ready', sendToken:diagnosticSendToken,
  });
  await until(() => shown('Текущий текст остался в редакторе. Для отправки нажмите «Отправить» ещё раз.'), 'Ordinary send result was lost');
  diagnosticButton().click();
  const lateLockedDiagnostic = await request(diagnosticReads, 4, [peerId, newestDiagnosticDraftToken]);
  for (const listener of listeners) listener();
  await until(() => !diagnosticDialog() && !draftEditor(), 'Privacy clear left diagnostics visible');
  lateLockedDiagnostic.resolve({
    status:'ready', currentRoute:'late private diagnostic response', backupRoute:null, availability:'reachable', roundTripMs:30,
    pendingTexts:3, preparedPackets:4,
  });
  await delay(30);
  check(!diagnosticDialog() && !shown('late private diagnostic response') && !shown(diagnosticDraft) && !shown(noDeliveryRoute) &&
    draftSaves.length === diagnosticDraftSaves, 'Late diagnostics response leaked after the protected conversation locked');
  delete window.desktop.readFriendsRelayDiagnostics;

  const relayLists = [], relayPreviews = [], relayChanges = [], relayProbes = [];
  const candidateLists = [], candidateChecks = [], candidateConfirmations = [], candidateOffers = [];
  const denyChanges = [], relayReports = [], autoAddChanges = [];
  let deniedRelays = [];
  let autoAdd = true;
  const route = { origin:'https://selected.example', relayId:'a'.repeat(64), generationId:'b'.repeat(64), tlsFingerprint:'c'.repeat(64) };
  const node = { peerProfileId:peerId, alias:'Confirmed contact', route };
  const relayMethods = Object.fromEntries(['listFriendsRelaySelections','probeFriendsRelaySelection','inspectFriendsContactCard','previewFriendsRelayChoices',
    'previewFriendsRelayRevocation','applyFriendsRelayChoice','readFriendsRelayDenylist','changeFriendsRelayDenylist',
    'copyFriendsRelayReport','setFriendsRelayAutoAdd','listFriendsRelayCandidates','checkFriendsRelayCandidate',
    'confirmFriendsRelayCandidate'].map(key => [key, window.desktop[key]]));
  window.desktop.listFriendsRelaySelections = (...args) => deferred(relayLists, args);
  window.desktop.listFriendsRelayCandidates = (...args) => deferred(candidateLists, args);
  window.desktop.checkFriendsRelayCandidate = (...args) => deferred(candidateChecks, args);
  window.desktop.confirmFriendsRelayCandidate = (...args) => deferred(candidateConfirmations, args);
  window.desktop.offerFriendsRelayCandidate = (...args) => deferred(candidateOffers, args);
  window.desktop.probeFriendsRelaySelection = (...args) => deferred(relayProbes, args);
  window.desktop.inspectFriendsContactCard = () => Promise.resolve({ status:'invalid-card' });
  window.desktop.previewFriendsRelayChoices = () => Promise.resolve({ status:'none' });
  window.desktop.previewFriendsRelayRevocation = (...args) => deferred(relayPreviews, args);
  window.desktop.applyFriendsRelayChoice = (...args) => deferred(relayChanges, args);
  window.desktop.readFriendsRelayDenylist = async () => ({ status:'ready', relayIds:deniedRelays, autoAdd });
  window.desktop.changeFriendsRelayDenylist = (...args) => deferred(denyChanges, args);
  window.desktop.setFriendsRelayAutoAdd = (...args) => deferred(autoAddChanges, args);
  window.desktop.copyFriendsRelayReport = (...args) => deferred(relayReports, args);
  await enterFriends([{ peerId }]);
  const relayOpen = opens.length;
  await click(peerId);
  const preservedRelayDraft = 'Draft preserved through Relays';
  const relayConversation = { ...firstMessage, peerId, draft:preservedRelayDraft, draftToken:'relay-draft',
    sendToken:'relay-send', deliveryRouteMissing:true, items:[pendingOutgoing, ...firstMessage.items] };
  (await request(opens, relayOpen, [peerId, null])).resolve(relayConversation);
  const sendsBeforeRelayNavigation = conversationSends.length;
  (await until(() => messages()?.querySelector('[aria-label="Ожидает подготовки к отправке"]'),
    'The saved waiting message did not appear')).click();
  const openMissingRelay = await until(() => [...(statusDialog()?.querySelectorAll('button') ?? [])]
    .find(control => control.textContent.trim() === 'Открыть узлы'), 'The message status did not offer Relay setup');
  check(statusDialog().textContent.includes('Для этого контакта не выбран узел доставки.'),
    'The dialog did not explain the missing selected route');
  openMissingRelay.click();
  (await request(relayLists, 0, [null])).resolve({ status:'ready', items:[], nextCursor:'bounded-choices-page' });
  await until(() => shown('Показана часть выбранных маршрутов.'), 'Incomplete Relay pages were not identified');
  check(!profile().querySelector('.friends-relay-count'), 'An incomplete Relay page claimed a total');
  await click('Показать ещё');
  const otherNode = { peerProfileId:secondPeer, alias:'Another confirmed contact', route };
  (await request(relayLists, 1, ['bounded-choices-page'])).resolve({ status:'ready', items:[node, otherNode], nextCursor:null });
  await until(() => profile()?.querySelector('.friends-relay-nodes tbody')?.textContent.includes(node.route.origin), 'Selected node did not appear after an empty page');
  check(shown(node.alias) && !profile().querySelector('.friends-relay-nodes a') && !draftEditor(),
    'Node list opened remote content or kept the conversation mounted');
  const nodeRow = alias => [...profile().querySelectorAll('.friends-relay-nodes tbody tr')]
    .find(row => [...row.cells].some(cell => cell.textContent === alias));
  const checkConnection = alias => [...nodeRow(alias).querySelectorAll('button')].find(control => control.textContent.trim() === 'Проверить связь');
  const nodeCount = () => profile().querySelector('.friends-relay-count');
  const uncheckedRouteHint = () => profile().querySelector('.friends-relay-unverified');
  const suggestions = () => document.querySelector('dialog[open][aria-label="Предложения Relay"]');
  const suggestionButton = label => [...(suggestions()?.querySelectorAll('button') ?? [])].find(item => item.textContent.trim() === label);
  const suggestionRow = origin => [...(suggestions()?.querySelectorAll('tbody tr') ?? [])].find(row => row.cells[0].textContent === origin);
  const candidateTrigger = [...nodeRow(node.alias).querySelectorAll('button')].find(item => item.textContent.trim() === 'Предложения Relay');
  check(candidateLists.length === 0 && candidateChecks.length === 0, 'Reading the selected list fetched another contact’s candidate');
  candidateTrigger.focus();
  candidateTrigger.click();
  const candidateRoute = { ...route, origin:'https://suggested.example', relayId:'f'.repeat(64) };
  const candidate = { route:candidateRoute, revision:1, expiresAtMs:Date.now() + 60_000, status:'pending-compatibility' };
  const awaitingGrant = { ...candidate, route:{ ...candidateRoute, origin:'https://grant-required.example' }, status:'pending-admission' };
  const deniedCandidate = { ...candidate, route:{ ...candidateRoute, origin:'https://expired-candidate.example' }, expiresAtMs:Date.now() - 10_000 };
  const autoReady = { ...candidate, route:{ ...candidateRoute, origin:'https://checked-automatically.example', relayId:'9'.repeat(64) },
    status:'ready-to-confirm' };
  (await request(candidateLists, 0, [peerId])).resolve({ status:'ready', items:[{ token:'awaiting-grant', ...awaitingGrant },
    { token:'check-once', ...candidate }, autoReady, { token:'expired', ...deniedCandidate }],
    offers:[{ token:'private-local-relay-offer', label:'backup.pawtalk.net', device:'AABBCCDD' }] });
  await until(() => suggestionRow(candidateRoute.origin)?.textContent.includes('Совместимость не подтверждена'), 'Unchecked candidate did not appear');
  check(suggestions().textContent.includes('Основной маршрут ' + node.route.origin) && suggestions().textContent.includes(candidateRoute.origin) &&
    suggestions().textContent.includes('Требуется допуск к Relay') && !suggestions().textContent.includes(deniedCandidate.route.origin) &&
    !suggestions().querySelector('a, input') && suggestions().querySelectorAll('tbody button').length === 1 &&
    nodeCount().textContent.trim() === '0/1' && candidateChecks.length === 0, 'Candidate display misrepresented the selected route or exposed an unchecked action');
  check(suggestionRow(autoReady.route.origin)?.textContent.includes('Совместимость подтверждена') &&
    !suggestionRow(autoReady.route.origin).querySelector('button') && relayChanges.length === 0 && relayProbes.length === 0,
    'Automatic compatibility was misrepresented as a selection or an available confirmation action');
  const sendProposal = await until(() => suggestionButton('Отправить предложение'), 'Missing a qualified local Relay proposal');
  check(suggestions().textContent.includes('backup.pawtalk.net') && candidateOffers.length === 0 &&
    !suggestions().innerHTML.includes('private-local-relay-offer'), 'Proposal offer leaked authority or sent before the explicit action');
  sendProposal.click();
  const proposal = await request(candidateOffers, 0, [peerId, 'private-local-relay-offer']);
  sendProposal.click();
  proposal.resolve({ status:'submitted' });
  await until(() => suggestions().textContent.includes('Предложение принято Relay.') && !suggestionButton('Отправить предложение'),
    'Submitted proposal did not consume its one-use action');
  check(candidateOffers.length === 1 && relayChanges.length === 0, 'Offering a Relay changed the primary route');
  const candidateCheck = suggestionButton('Проверить совместимость');
  candidateCheck.focus();
  candidateCheck.click();
  const verifiedCandidate = await request(candidateChecks, 0, [peerId, 'check-once']);
  candidateCheck.click();
  check(candidateChecks.length === 1, 'Candidate check reused the in-flight token');
  verifiedCandidate.resolve({ status:'ready', candidate:{ ...candidate, status:'ready-to-confirm' } });
  await until(() => suggestionRow(candidateRoute.origin)?.textContent.includes('Совместимость подтверждена'), 'Candidate did not display verified compatibility');
  check(!suggestions().querySelector('tbody button') && suggestions().textContent.includes('отдельное подтверждение на обоих устройствах') &&
    document.activeElement === suggestionButton('Обновить предложения') && relayChanges.length === 0 && relayProbes.length === 0,
    'Verified compatibility activated a route, lost focus, or implied ready delivery');
  suggestionButton('Обновить предложения').click();
  (await request(candidateLists, 1, [peerId])).resolve({ status:'ready', items:[{ token:'new-check', ...candidate }] });
  await until(() => suggestionButton('Проверить совместимость'), 'Refreshing suggestions reused an observation or old token');
  suggestionButton('Проверить совместимость').click();
  (await request(candidateChecks, 1, [peerId, 'new-check'])).resolve({ status:'ready', candidate });
  await until(() => suggestions()?.textContent.includes('Не удалось подтвердить совместимость'), 'Unconfirmed compatibility looked usable');
  check(!suggestionButton('Проверить совместимость'), 'A completed check left its one-use token available for a retry');
  suggestionButton('Обновить предложения').click();
  (await request(candidateLists, 2, [peerId])).resolve({ status:'ready', items:[{ token:'one-more-check', ...candidate }] });
  await until(() => suggestionButton('Проверить совместимость'), 'Fresh suggestions did not permit a new check');
  suggestionButton('Проверить совместимость').click();
  const lateCandidate = await request(candidateChecks, 2, [peerId, 'one-more-check']);
  suggestions().dispatchEvent(new Event('cancel', { bubbles:true, cancelable:true }));
  lateCandidate.resolve({ status:'ready', candidate:{ ...candidate, status:'ready-to-confirm' } });
  await until(() => !suggestions() && document.activeElement === candidateTrigger, 'Closing suggestions failed to restore focus');
  check(!shown(candidateRoute.origin) && nodeCount().textContent.trim() === '0/1', 'A late suggestion escaped its window or switched the selected Relay');
  const savedLanguage = window.desktop.getLanguage;
  window.desktop.getLanguage = async () => 'en';
  await initializeLanguage();
  candidateTrigger.click();
  (await request(candidateLists, 3, [peerId])).resolve({ status:'ready', items:[{ token:'english-check', ...candidate },
    { ...autoReady, canConfirm:true, token:'english-approval' }] });
  const englishSuggestions = await until(() => document.querySelector('dialog[open][aria-label="Relay suggestions"]'),
    'English suggestion title is missing');
  await until(() => englishSuggestions.textContent.includes('Compatibility unverified'), 'English compatibility state is missing');
  check(englishSuggestions.textContent.includes('Primary route') && englishSuggestions.textContent.includes('Check compatibility') &&
    englishSuggestions.textContent.includes('Approve connection') && candidateConfirmations.length === 0,
    'English suggestion controls fell back to Russian');
  [...englishSuggestions.querySelectorAll('button')].find(item => item.textContent.trim() === 'Refresh suggestions').click();
  (await request(candidateLists, 4, [peerId])).resolve({ status:'locked' });
  await until(() => englishSuggestions.textContent.includes('Could not check Relay suggestions'), 'Unavailable suggestions were reported as current');
  check(!englishSuggestions.textContent.includes(candidateRoute.origin), 'A locked candidate response left the prior proposal visible');
  window.desktop.getLanguage = savedLanguage;
  await initializeLanguage();
  englishSuggestions.dispatchEvent(new Event('cancel', { bubbles:true, cancelable:true }));
  await until(() => !englishSuggestions.isConnected && document.activeElement === candidateTrigger, 'Closing translated suggestions lost focus');
  candidateTrigger.click();
  (await request(candidateLists, 5, [peerId])).resolve({ status:'ready', items:[{ ...autoReady, canConfirm:true, token:'first-approval' }] });
  const authorizeCandidate = await until(() => suggestionButton('Подтвердить подключение'), 'Qualified explicit confirmation was missing');
  authorizeCandidate.focus();
  authorizeCandidate.click();
  const declinedCandidate = await request(candidateConfirmations, 0, [peerId, 'first-approval']);
  authorizeCandidate.click();
  check(candidateConfirmations.length === 1, 'Confirmation triggered more than one approval');
  declinedCandidate.resolve({ status:'cancelled' });
  await until(() => !suggestionButton('Подтвердить подключение'), 'Cancelled action left a consumed token usable');
  suggestionButton('Обновить предложения').click();
  (await request(candidateLists, 6, [peerId])).resolve({ status:'ready', items:[{ ...autoReady, canConfirm:true, token:'second-approval' }] });
  (await until(() => suggestionButton('Подтвердить подключение'), 'Refreshing did not give a new approval')).click();
  (await request(candidateConfirmations, 1, [peerId, 'second-approval'])).resolve({ status:'ready',
    candidate:{ ...autoReady, status:'awaiting-peer-confirmation' } });
  await until(() => suggestionRow(autoReady.route.origin)?.textContent.includes('Ожидаем подтверждения на обоих устройствах'),
    'First confirmation was shown as ready delivery');
  check(!suggestionButton('Подтвердить подключение') && document.activeElement === suggestionButton('Обновить предложения'),
    'Waiting on an existing approval offered another consent or stranded focus');
  await delay(5_100);
  check(candidateConfirmations.length === 2 && suggestions().textContent.includes('Ожидаем подтверждения на обоих устройствах'),
    'Quiet status refresh requested a new approval or hid the pending route');
  (await request(candidateLists, 7, [peerId])).resolve({ status:'ready', items:[{ ...autoReady, status:'confirmed-standby' }] });
  await until(() => suggestionRow(autoReady.route.origin)?.textContent.includes('Подтверждён на обоих устройствах'),
    'Bilateral confirmation was not displayed');
  check(suggestions().textContent.includes('Основной маршрут ' + node.route.origin) && relayChanges.length === 0 &&
    nodeCount().textContent.trim() === '0/1', 'Bilateral confirmation changed the selected route or available node count');
  suggestions().dispatchEvent(new Event('cancel', { bubbles:true, cancelable:true }));
  await until(() => !suggestions() && document.activeElement === candidateTrigger, 'Closing confirmed suggestions lost focus');
  const autoChoice = await until(() => [...profile().querySelectorAll('label.toggle-row')]
    .find(label => label.textContent.includes('Автоматически добавлять Relay для друзей'))?.querySelector('input'),
  'The automatic Relay selection preference did not load');
  check(autoChoice.checked, 'The automatic Relay selection preference was not enabled');
  autoChoice.click();
  const disableAutoChoice = await request(autoAddChanges, 0, [false]);
  autoAdd = false;
  disableAutoChoice.resolve({ status:'updated' });
  await until(() => !autoChoice.checked && !autoChoice.disabled, 'Opting out did not update the relay setting');
  check(shown(node.alias) && !button('Предложения Relay') && relayProbes.length === 0 && candidateChecks.length === 3,
    'Opting out replaced the selection, exposed candidate actions or probed another Relay');
  check(relayProbes.length === 0 && nodeRow(node.alias).textContent.includes('Не проверен'), 'Listing Relay selections probed the network');
  check(nodeCount().textContent.trim() === '0/1', 'A shared node was counted twice or credited as reachable before a check');
  check(uncheckedRouteHint()?.textContent.includes('ещё не подтверждена') &&
    nodeCount().getAttribute('aria-label').includes('по последним проверкам маршрутов'),
    'Unverified routes were presented as confirmed unavailable or the scoped count was inaccessible');
  const nodeCheck = checkConnection(node.alias);
  nodeCheck.focus();
  nodeCheck.click();
  const probeResult = await request(relayProbes, 0, [peerId, route]);
  checkConnection(otherNode.alias).click();
  check(relayProbes.length === 1 && document.activeElement === nodeCheck, 'Node probe overlapped or lost its initiating focus');
  probeResult.resolve({ status:'ready', availability:'reachable', roundTripMs:18 });
  await until(() => nodeRow(node.alias)?.textContent.includes('Доступен · 18 мс'), 'Node did not show measured reachability');
  check(nodeRow(otherNode.alias).textContent.includes('Не проверен'), 'Reachability leaked to a different contact on the same Relay');
  check(nodeCount().textContent.trim() === '1/1' && nodeCount().getAttribute('aria-label').includes('1 из 1'), 'Verified Relay count was missing or inaccessible');
  check(!uncheckedRouteHint(), 'A reachable route still claimed no route was confirmed');
  checkConnection(otherNode.alias).click();
  (await request(relayProbes, 1, [secondPeer, route])).resolve({ status:'ready', availability:'unavailable', roundTripMs:null });
  await until(() => nodeRow(otherNode.alias).textContent.includes('Недоступен'), 'The second scoped check lost its result');
  check(nodeRow(node.alias).textContent.includes('Доступен · 18 мс') && nodeCount().textContent.trim() === '1/1',
    'Checking another contact discarded or overwrote the first result');
  checkConnection(node.alias).click();
  (await request(relayProbes, 2, [peerId, route])).resolve({ status:'ready', availability:'unavailable', roundTripMs:null });
  await until(() => nodeCount().textContent.trim() === '0/1' && shown('Последние проверки не подтвердили ни одного выбранного маршрута.'),
    'All-unavailable state did not explain how to recover');
  check(!uncheckedRouteHint(), 'Failed route checks were still described as unverified');
  await click('Добавить узел из карточки');
  await until(() => document.querySelector('dialog[open][aria-label="Проверить карточку контакта"]'), 'Node add bypassed the signed-card form');
  const cardDialog = document.querySelector('dialog[open][aria-label="Проверить карточку контакта"]');
  cardDialog.dispatchEvent(new Event('cancel', { bubbles:true, cancelable:true }));
  const replacementRoute = { ...route, generationId:'e'.repeat(64) };
  (await request(relayLists, 2, [null])).resolve({ status:'ready', items:[node, { ...otherNode, route:replacementRoute }], nextCursor:null });
  await until(() => document.activeElement === button('Добавить узел из карточки'), 'Closing the card form failed to restore focus');
  check(nodeRow(node.alias).textContent.includes('Недоступен') && relayProbes.length === 3,
    'Refreshing the same selected route discarded a fresh observation or started an unsolicited probe');
  check(nodeRow(otherNode.alias).textContent.includes('Не проверен') && nodeCount().textContent.trim() === '0/2',
    'A replaced Relay generation inherited a prior observation or was counted as the same node');
  check(uncheckedRouteHint() && !shown('Последние проверки не подтвердили ни одного выбранного маршрута.'),
    'An unchecked replacement route was misreported as a failed check');
  const staleRevokeAction = button('Отключить для контакта');
  staleRevokeAction.focus();
  staleRevokeAction.click();
  const revokeDialog = () => document.querySelector('dialog[open][aria-label="Отключить узел для контакта?"]');
  const revokeAction = label => [...(revokeDialog()?.querySelectorAll('button') ?? [])]
    .find(control => control.textContent.trim() === label);
  await until(revokeDialog, 'Disconnecting a Relay did not request confirmation');
  check(revokeDialog().textContent.includes(node.alias) && revokeDialog().textContent.includes(route.origin) &&
    revokeDialog().textContent.includes('Переписка, черновики') && relayPreviews.length === 0,
    'Relay disconnect did not explain its scope before invoking the native path');
  revokeAction('Оставить узел').click();
  await until(() => !revokeDialog() && document.activeElement === staleRevokeAction,
    'Cancelling Relay disconnect did not return focus to its action');
  staleRevokeAction.click();
  await until(revokeDialog, 'Relay disconnect could not be reopened');
  revokeAction('Отключить узел').click();
  (await request(relayPreviews, 0, [peerId])).resolve({ status:'ready', peerProfileId:peerId,
    choices:[{ token:'changed-selection', route:{ ...route, generationId:'d'.repeat(64) } }] });
  (await request(relayLists, 3, [null])).resolve({ status:'ready', items:[node], nextCursor:null });
  await until(() => shown('Не удалось обновить список узлов. Проверьте его ещё раз.'), 'Changed route was not treated as stale');
  check(relayChanges.length === 0, 'The changed route reached native confirmation');
  check(document.activeElement === staleRevokeAction, 'Stale Relay revoke did not return focus to the retained action');
  await click('Отключить для контакта');
  await until(revokeDialog, 'A second Relay disconnect did not request confirmation');
  revokeAction('Отключить узел').click();
  (await request(relayPreviews, 1, [peerId])).resolve({ status:'ready', peerProfileId:peerId,
    choices:[{ token:'exact-selection', route }] });
  (await request(relayChanges, 0, ['exact-selection'])).resolve({ status:'revoked' });
  (await request(relayLists, 4, [null])).resolve({ status:'ready', items:[], nextCursor:null });
  await until(() => shown('Для подтверждённых контактов пока не выбраны узлы.') && !shown(node.route.origin), 'Confirmed revoke did not refresh the list');
  check(nodeCount().textContent.trim() === '0/0', 'Revoked selection remained in the displayed count');
  check(document.activeElement === profile()?.querySelector('.friends-relay-overview'),
    'Removing a Relay selection left focus on its detached row action');
  const relayResume = resumes.length;
  await click('Назад');
  (await request(resumes, relayResume, [])).resolve(relayConversation);
  await until(() => exactDraft(preservedRelayDraft) && messages()?.querySelector('[aria-label="Ожидает подготовки к отправке"]'),
    'Returning from Relays did not restore the saved draft and waiting message');
  check(!statusDialog() && conversationSends.length === sendsBeforeRelayNavigation,
    'Opening route setup resumed a send or reopened the old status dialog');
  await click('Открыть узлы');
  (await request(relayLists, 5, [null])).resolve({ status:'ready', items:[node], nextCursor:null });
  const blockRelayAction = await until(() => button('Заблокировать Relay'), 'Relay block action did not load');
  blockRelayAction.focus();
  blockRelayAction.click();
  deniedRelays = [route.relayId];
  (await request(denyChanges, 0, [{ relayId:route.relayId, peerProfileId:peerId, denied:true }])).resolve({ status:'updated' });
  (await request(relayLists, 6, [null])).resolve({ status:'ready', items:[{ ...node, blocked:true }], nextCursor:null });
  await until(() => shown('Заблокирован на этом устройстве') && shown('Заблокированные Relay') && button('Разблокировать Relay'),
    'A locally blocked Relay lost its selected contact or did not enter the denylist');
  check(document.activeElement === profile()?.querySelector('.friends-relay-overview'),
    'Blocking a Relay left focus on its removed row action');
  check(shown(node.alias) && !button('Проверить связь') && relayProbes.length === 3 && relayChanges.length === 1,
    'Blocking a Relay probed it or removed the preserved selected contact');
  const disabledBatch = [...profile().querySelectorAll('button')]
    .find(control => control.textContent.trim() === 'Проверить показанные маршруты');
  check(nodeCount().textContent.trim() === '0/0' && disabledBatch?.disabled,
    'A disabled Relay is still counted or can be checked in a batch');
  const reportTrigger = button('Подготовить жалобу');
  reportTrigger.click();
  const reportDialog = () => document.querySelector('dialog[open][aria-label="Жалоба оператору Relay"]');
  const reportPanel = await until(reportDialog, 'No operator report for the blocked Relay');
  const reportNote = reportPanel.querySelector('textarea');
  const includeContact = reportPanel.querySelector('input[type="checkbox"]');
  const copyReport = [...reportPanel.querySelectorAll('button')].find(item => item.textContent === 'Скопировать жалобу');
  check(reportPanel.textContent.includes(route.origin) && reportPanel.textContent.includes(route.generationId) &&
    !includeContact.checked && copyReport.disabled && relayReports.length === 0, 'Report did not stage only the intended Relay');
  const reportText = 'Selected note for the operator';
  Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(reportNote, reportText);
  reportNote.dispatchEvent(new Event('input', { bubbles:true }));
  await until(() => !copyReport.disabled, 'A manually entered note did not enable report export');
  copyReport.click();
  (await request(relayReports, 0, [{ peerProfileId:peerId, route, includePeerProfileId:false, details:reportText }]))
    .resolve({ status:'copied' });
  await until(() => reportPanel.textContent.includes('Жалоба скопирована.'), 'The report export did not confirm the explicit copy');
  includeContact.click();
  await until(() => reportPanel.textContent.includes(peerId), 'The selected contact ID was not previewed');
  copyReport.click();
  (await request(relayReports, 1, [{ peerProfileId:peerId, route, includePeerProfileId:true, details:reportText }]))
    .resolve({ status:'copied' });
  await until(() => reportPanel.textContent.includes('Жалоба скопирована.'), 'Report with contact ID did not confirm export');
  reportPanel.querySelector('.modal-actions button').click();
  await until(() => !reportDialog() && document.activeElement === reportTrigger, 'Closing a report did not restore focus');
  check(relayProbes.length === 3 && !reportDialog(), 'Preparing a report tried to contact a Relay');
  await click('Разблокировать Relay');
  deniedRelays = [];
  (await request(denyChanges, 1, [{ relayId:route.relayId, denied:false }])).resolve({ status:'updated' });
  const blockedNode = { ...otherNode, alias:'Excluded Relay', peerProfileId:'3'.repeat(64), blocked:true,
    route:{ ...route, origin:'https://unselected.pawtalk.com', relayId:'3'.repeat(64) } };
  (await request(relayLists, 7, [null])).resolve({ status:'ready',
    items:[node, { ...otherNode, route:replacementRoute }, blockedNode], nextCursor:null });
  await until(() => shown('Не проверен') && !shown('Заблокированные Relay'), 'Allowing the exact Relay revived old reachability or lost its choice');
  const checkShown = button('Проверить показанные маршруты');
  const previousRelayTimeout = window.setTimeout;
  const previousRelayClearTimeout = window.clearTimeout;
  const previousRelayClock = performance.now;
  let relayClockAdvance = 0;
  let observationTimer;
  let expireObservation;
  window.clearTimeout = timer => {
    if (timer === observationTimer) {
      observationTimer = undefined;
      expireObservation = undefined;
    }
    previousRelayClearTimeout(timer);
  };
  performance.now = () => previousRelayClock.call(performance) + relayClockAdvance;
  window.setTimeout = (callback, ms, ...args) => {
    const timer = previousRelayTimeout(callback, ms, ...args);
    if (ms > 59_000 && ms <= 60_000) {
      observationTimer = timer;
      expireObservation = (slack = 100) => {
        window.clearTimeout(timer);
        relayClockAdvance += ms + slack;
        callback(...args);
      };
    }
    return timer;
  };
  check(nodeCount().textContent.trim() === '0/2', 'A blocked node entered the selected count');
  checkShown.focus();
  checkShown.click();
  const firstBatch = await request(relayProbes, 3, [peerId, route]);
  checkShown.click();
  check(relayProbes.length === 4 && document.activeElement === checkShown, 'Batch checks overlapped or lost focus');
  firstBatch.resolve({ status:'ready', availability:'reachable', roundTripMs:22 });
  (await request(relayProbes, 4, [secondPeer, replacementRoute])).resolve({
    status:'ready', availability:'unavailable', roundTripMs:null, issue:'relay-unavailable' });
  await until(() => nodeCount().textContent.trim() === '1/2' && !checkShown.hasAttribute('aria-disabled'),
    'The batch did not report both exact selected routes');
  check(relayProbes.length === 5 && shown('Доступен · 22 мс'), 'The batch checked a blocked node or lost a selected result');
  (await until(() => expireObservation, 'No Relay observation expiry was scheduled'))();
  (await request(relayProbes, 5, [secondPeer, replacementRoute])).resolve({
    status:'ready', availability:'reachable', roundTripMs:31 });
  await until(() => nodeCount().textContent.trim() === '1/2' && shown('Доступен · 31 мс') &&
    !checkShown.hasAttribute('aria-disabled'), 'The bounded recheck did not update only the recovered selected route');
  check(relayProbes.length === 6 && relayChanges.length === 1,
    'The recovered observation repeated another route or changed a selection');
  checkConnection(otherNode.alias).click();
  (await request(relayProbes, 6, [secondPeer, replacementRoute])).resolve({
    status:'ready', availability:'unavailable', roundTripMs:null, issue:'relay-unavailable' });
  await until(() => nodeRow(otherNode.alias).textContent.includes('Недоступен') && expireObservation,
    'The newly unavailable selected route did not schedule a recheck');
  expireObservation();
  (await request(relayProbes, 7, [secondPeer, replacementRoute])).resolve({
    status:'ready', availability:'unavailable', roundTripMs:null, issue:'relay-unavailable' });
  await until(() => nodeRow(otherNode.alias).textContent.includes('Недоступен') && expireObservation,
    'The failed automatic observation did not appear');
  expireObservation();
  await until(() => nodeRow(otherNode.alias).textContent.includes('Не проверен'), 'The one retry did not expire normally');
  check(relayProbes.length === 8, 'A failed automatic recheck silently started recurring probes');

  const unavailableProbe = { status:'ready', availability:'unavailable', roundTripMs:null, issue:'relay-unavailable' };
  checkShown.focus();
  checkShown.click();
  (await request(relayProbes, 8, [peerId, route])).resolve(unavailableProbe);
  (await request(relayProbes, 9, [secondPeer, replacementRoute])).resolve(unavailableProbe);
  await until(() => [node.alias, otherNode.alias].every(alias => nodeRow(alias).textContent.includes('Недоступен')) &&
    !checkShown.hasAttribute('aria-disabled') && expireObservation, 'Both unavailable selected routes did not schedule expiry');
  expireObservation(1_000);
  const firstAutomaticRetry = await request(relayProbes, 10, [peerId, route]);
  check(relayProbes.length === 11 && document.activeElement === checkShown, 'Automatic retries overlapped or moved focus');
  firstAutomaticRetry.resolve({ status:'ready', availability:'reachable', roundTripMs:42 });
  (await request(relayProbes, 11, [secondPeer, replacementRoute])).resolve(unavailableProbe);
  await until(() => nodeRow(node.alias).textContent.includes('Доступен · 42 мс') &&
    nodeRow(otherNode.alias).textContent.includes('Недоступен') && !checkShown.hasAttribute('aria-disabled') && expireObservation,
    'Simultaneous expiry lost a selected route recheck or its result');
  expireObservation(1_000);
  await until(() => [node.alias, otherNode.alias].every(alias => nodeRow(alias).textContent.includes('Не проверен')),
    'The two automatically rechecked observations did not expire');
  check(relayProbes.length === 12, 'A simultaneous expiry started a recurring check');

  checkShown.click();
  const lateRelayProbe = await request(relayProbes, 12, [peerId, route]);
  for (const listener of listeners) listener();
  lateRelayProbe.resolve({ status:'ready', availability:'reachable', roundTripMs:971 });
  await delay(30);
  check(relayProbes.length === 13 && !shown(node.route.origin) && !shown(node.alias) && !shown('Доступен · 971 мс') &&
    !expireObservation, 'A late result restored Relay data or started another check after privacy clear');
  window.setTimeout = previousRelayTimeout;
  window.clearTimeout = previousRelayClearTimeout;
  performance.now = previousRelayClock;
  for (const [key, previous] of Object.entries(relayMethods)) {
    if (previous === undefined) delete window.desktop[key];
    else window.desktop[key] = previous;
  }

  const pagedRoutes = [];
  root.render(createElement(FriendsRelayNodes, {
    list: (...args) => deferred(pagedRoutes, args), onClear: () => () => {},
  }));
  (await request(pagedRoutes, 0, [null])).resolve({ status:'ready', items:[node], nextCursor:'next-relay-page' });
  const pagedList = () => document.querySelector('.friends-relay-nodes');
  const moreRoutes = () => [...(pagedList()?.querySelectorAll('button') ?? [])]
    .find(control => control.textContent.trim() === 'Показать ещё');
  await until(() => pagedList()?.textContent.includes(node.alias) && moreRoutes(), 'First Relay page disappeared');
  moreRoutes().click();
  (await request(pagedRoutes, 1, ['next-relay-page'])).resolve({ status:'unavailable' });
  await until(() => pagedList()?.textContent.includes('Показанные маршруты сохранены'),
    'Continuation failure did not explain the retained routes');
  check(pagedList().textContent.includes(node.alias) && moreRoutes() && !pagedList().querySelector('.friends-relay-count'),
    'Continuation failure cleared known routes or claimed a complete count');
  moreRoutes().click();
  (await request(pagedRoutes, 2, ['next-relay-page'])).resolve({ status:'ready', items:[], nextCursor:'next-relay-page' });
  await until(() => pagedRoutes.length === 3 && pagedList()?.textContent.includes('Показанные маршруты сохранены'),
    'A repeated Relay cursor was accepted');
  check(pagedList().textContent.includes(node.alias) && moreRoutes(), 'Invalid cursor destroyed the first Relay page');
  moreRoutes().click();
  (await request(pagedRoutes, 3, ['next-relay-page'])).resolve({ status:'ready', items:[otherNode], nextCursor:null });
  await until(() => pagedList()?.textContent.includes(otherNode.alias) && pagedList()?.querySelector('.friends-relay-count'),
    'Retry did not complete the retained Relay list');
  check(!pagedList().textContent.includes('Показанные маршруты сохранены') &&
    pagedList().querySelector('.friends-relay-count').textContent.trim() === '0/1',
    'A successful continuation retained the stale error or counted a shared Relay twice');

  await enterFriends([{ peerId }]);
  const mixedOpen = opens.length;
  await click(peerId);
  const mixedIncoming = { ...firstMessage.items[0], text:'Incoming same-ID record to preserve' };
  const otherOutgoing = { ...confirmedOutgoing, messageId:'9'.repeat(64), text:'Another local outgoing record' };
  (await request(opens, mixedOpen, [peerId, null])).resolve({ ...firstMessage, peerId,
    outgoingHistory:true, items:[otherOutgoing, confirmedOutgoing, mixedIncoming] });
  const outgoingDelete = await until(() => removeButton(confirmedOutgoing.text), 'Outgoing local removal is missing');
  outgoingDelete.click();
  await until(() => removalDialog()?.textContent.includes('Сообщения в очереди по-прежнему могут быть отправлены.'),
    'Outgoing deletion omitted the pending delivery explanation');
  const nextRemoval = removals.length;
  (await until(() => modalButton('Удалить'), 'Missing outgoing confirmation')).click();
  (await request(removals, nextRemoval, [peerId, confirmedOutgoing.messageId, 'outgoing'])).resolve({ status:'removed' });
  const afterRemove = await request(opens, mixedOpen + 1, [peerId, null]);
  check(!shown(confirmedOutgoing.text) && shown(mixedIncoming.text) && shown(otherOutgoing.text),
    'Local removal targeted another direction or kept the removed outgoing text visible');
  afterRemove.resolve({ ...firstMessage, peerId, outgoingHistory:true, items:[otherOutgoing, mixedIncoming] });
  await until(() => !removalDialog(), 'Outgoing deletion did not refresh the conversation');
  await click(clearHistoryLabel);
  await until(() => clearingDialog()?.textContent.includes('Сообщения в очереди по-прежнему могут быть отправлены.'),
    'Mixed clear omitted the pending delivery explanation');
  const nextClear = clearCalls.length;
  (await until(() => clearDialogButton(clearHistoryLabel), 'Missing mixed clear confirmation')).click();
  (await request(clearCalls, nextClear, [peerId, 'conversation'])).resolve({ status:'cleared' });
  const afterClear = await request(opens, mixedOpen + 2, [peerId, null]);
  check(!shown(mixedIncoming.text) && !shown(otherOutgoing.text), 'Mixed clear retained a private message after confirmation');
  afterClear.resolve({ ...clearedPage(peerId), outgoingHistory:true });
  await until(() => !clearingDialog() && shown('Сохранённых сообщений пока нет.'), 'Mixed clear did not render its empty history');

  for (const listener of listeners) listener();
  const archiveIndex = lists.length;
  await click(labels.open);
  (await request(lists, archiveIndex, [null])).resolve({ ...ready([secondPeer]), outgoingHistory:true });
  await until(() => shown('Диалоги с сохранёнными сообщениями'), 'Readonly archive retained the incoming-only heading');
  const mixedArchiveRead = reads.length;
  const beforeArchiveOpens = opens.length;
  const archivedText = 'Разговор остался в локальном архиве';
  await click(secondPeer);
  (await request(reads, mixedArchiveRead, [secondPeer, null])).resolve({ status:'ready', outgoingHistory:true, nextCursor:null,
    items:[{ messageId: '9'.repeat(64), text: archivedText, sequence:null, direction:'outgoing', sentAtMs:500 }] });
  await until(() => shown(archivedText) && shown('Исходящее') && shown('История сообщений'), 'The outgoing-only archive did not open');
  check(!draftEditor() && !profile().querySelector('.friends-delivery-indicator, .friends-outgoing-actions') && opens.length === beforeArchiveOpens,
    'The archive exposed live delivery or send controls');
  await click(clearHistoryLabel);
  (await until(() => clearDialogButton(clearHistoryLabel), 'Outgoing-only archive could not be cleared')).click();
  (await request(clearCalls, nextClear + 1, [secondPeer, 'conversation'])).resolve({ status:'cleared' });
  (await request(reads, mixedArchiveRead + 1, [secondPeer, null])).resolve({ status:'ready', outgoingHistory:true, nextCursor:null, items:[] });
  await until(() => !shown(archivedText) && shown('Сохранённых сообщений пока нет.'), 'Archive clear did not remove the outgoing row');

  const requestResolutions = [];
  window.desktop.resolveFriendsRequest = (...args) => deferred(requestResolutions, args);
  const incomingRequest = { peerId, direction:'incoming', expiresAtMs:Date.now() + 60_000, actionToken:'request-proof-capability' };
  const thirdPeer = 'd'.repeat(64);
  const otherIncomingRequest = { ...incomingRequest, peerId:thirdPeer, actionToken:'other-request-proof-capability' };
  const outgoingRequest = { ...incomingRequest, peerId:secondPeer, direction:'outgoing' };
  const actionPage = requests.length;
  showPage('requests');
  (await request(requests, actionPage, [null])).resolve(favoritePage([incomingRequest, otherIncomingRequest, outgoingRequest]));
  await until(() => button('Принять запрос') && button('Отклонить запрос'), 'Authorized incoming request actions are missing');
  check(profile().querySelectorAll('.friends-request-actions').length === 2 &&
    profile().querySelector('button[aria-label="Принять запрос от ' + peerId + '"]') &&
    profile().querySelector('button[aria-label="Отклонить запрос от ' + thirdPeer + '"]'),
    'An outgoing request was presented with incoming actions');
  await click('Принять запрос');
  const rejectedAction = await request(requestResolutions, 0, [peerId, incomingRequest.actionToken, 'accept']);
  check(!button('Отклонить запрос') || button('Отклонить запрос').disabled,
    'Request resolution allowed concurrent actions');
  rejectedAction.resolve({ status:'unavailable' });
  await until(() => shown('Не удалось ответить на запрос.') && !button('Отклонить запрос')?.disabled,
    'A temporary failure discarded the request instead of allowing a retry');
  await click('Отклонить запрос');
  (await request(requestResolutions, 1, [peerId, incomingRequest.actionToken, 'decline'])).resolve({ status:'queued' });
  (await request(requests, actionPage + 1, [null])).resolve(favoritePage([outgoingRequest]));
  await until(() => shown('Ответ на запрос добавлен в очередь.') && !button('Принять запрос'),
    'A durable answer did not refresh the request list or show its queue state');

  for (const listener of directoryListeners) listener();
  (await request(requests, actionPage + 2, [null])).resolve(favoritePage([incomingRequest]));
  await click('Принять запрос');
  const lateResolution = await request(requestResolutions, 2, [peerId, incomingRequest.actionToken, 'accept']);
  for (const listener of listeners) listener();
  await until(() => !button('Отклонить запрос'), 'Lock retained request actions');
  lateResolution.resolve({ status:'queued' });
  await delay(30);
  check(!shown('Ответ на запрос добавлен в очередь.') && requests.length === actionPage + 3 &&
    document.getElementById('home-friends-title')?.textContent === 'Запросы',
    'A late reply exposed request state after lock');

  showPage('profile');
  await until(() => shown('Личный профиль PawTalk'), 'Prior request list did not close');
  showPage('requests');
  (await request(requests, actionPage + 3, [null])).resolve(favoritePage([incomingRequest]));
  const acceptedOpen = opens.length;
  const previousResumes = resumes.length;
  const previousContacts = contacts.length;
  await click('Принять запрос');
  (await request(requestResolutions, 3, [peerId, incomingRequest.actionToken, 'accept'])).resolve({ status:'queued' });
  const openedAccepted = await request(opens, acceptedOpen, [peerId, null]);
  check(resumes.length === previousResumes && contacts.length === previousContacts && requests.length === actionPage + 4 &&
    !button('Отклонить запрос'), 'Accept opened a competing list, resumed a different peer or refreshed Requests');
  openedAccepted.resolve({ ...history('d', 'Durably accepted peer history'), peerId, alias:'Accepted friend',
    draft:'Draft for the accepted friend', draftToken:'accepted-draft-token', sendToken:'accepted-send-token', deliveryRouteMissing:true });
  await until(() => shown('Accepted friend') && shown('Durably accepted peer history') && shown('Ответ на запрос добавлен в очередь.') &&
    shown(noDeliveryRoute) && exactDraft('Draft for the accepted friend'),
    'Accept did not open the exact confirmed conversation with its queue state and local no-route information');
  check(document.activeElement?.matches('.friends-conversation-heading') &&
    document.activeElement.querySelector('bdi')?.textContent === 'Accepted friend',
    'Accepted conversation did not receive heading focus');

  const localCancels = [];
  window.desktop.cancelFriendsUnstagedRequest = (...args) => deferred(localCancels, args);
  const localToken = 'local-cancel-token';
  const localRequest = { peerId:secondPeer, direction:'outgoing', expiresAtMs:Date.now() + 60_000,
    pendingLocal:true, cancelToken:localToken };
  showPage('requests');
  const localPage = requests.length;
  (await request(requests, localPage, [null])).resolve({ status:'ready', rows:[localRequest], nextCursor:'local-next' });
  await until(() => shown('Пакет ещё не подготовлен') && button('Отменить запрос'),
    'Only an unprepared local first-contact request may expose cancellation');
  await click('Показать ещё');
  (await request(requests, localPage + 1, ['local-next'])).resolve(favoritePage([outgoingRequest]));
  await until(() => profile().querySelectorAll('.friends-directory-rows li').length === 2 && button('Отменить запрос'),
    'Directory continuation replaced the local intent or collapsed two same-peer rows');
  await click('Отменить запрос');
  check(shown('Отмена удалит только этот локальный запрос до отправки.') && localCancels.length === 0,
    'Local cancellation sent before explicit confirmation');
  button('Подтвердить локальную отмену').focus();
  button('Подтвердить локальную отмену').dispatchEvent(new KeyboardEvent('keydown', { key:'Escape', bubbles:true }));
  await until(() => !shown('Отмена удалит только этот локальный запрос до отправки.') && localCancels.length === 0,
    'Escape did not dismiss the local cancellation confirmation');
  await click('Отменить запрос');
  await click('Оставить запрос');
  check(localCancels.length === 0 && !shown('Отмена удалит только этот локальный запрос до отправки.'),
    'Keeping an intent still called the protected cancellation path');
  await click('Отменить запрос');
  await click('Подтвердить локальную отмену');
  (await request(localCancels, 0, [secondPeer, localToken])).resolve({ status:'already-prepared' });
  (await request(requests, localPage + 2, [null])).resolve(favoritePage([outgoingRequest]));
  await until(() => shown('Пакет уже подготовлен. Запрос мог быть доставлен; локальная отмена недоступна.') &&
    !button('Отменить запрос'), 'Preparation race was presented as a withdrawn remote request');

  const nextLocalToken = 'next-local-cancel-token';
  showPage('profile');
  await until(() => !button('Отменить запрос') && !shown('Пакет уже подготовлен. Запрос мог быть доставлен; локальная отмена недоступна.'),
    'Local request view did not close before reopening');
  showPage('requests');
  (await request(requests, localPage + 3, [null])).resolve(favoritePage([{ ...localRequest, cancelToken:nextLocalToken }]));
  await click('Отменить запрос');
  await click('Подтвердить локальную отмену');
  (await request(localCancels, 1, [secondPeer, nextLocalToken])).resolve({ status:'cancelled' });
  (await request(requests, localPage + 4, [null])).resolve(favoritePage([]));
  await until(() => shown('Локальный запрос отменён до подготовки пакета.') && !button('Отменить запрос'),
    'Successful local cancellation did not refresh the scoped request');
  showPage('profile');
  await until(() => !shown('Локальный запрос отменён до подготовки пакета.'), 'Completed request view did not close');
  showPage('requests');
  const stalePage = requests.length;
  (await request(requests, stalePage, [null])).resolve(favoritePage([otherIncomingRequest]));
  await until(() => profile().querySelector('button[aria-label="Отклонить запрос от ' + thirdPeer + '"]'),
    'Second exact incoming request was not accessible');
  await click('Отклонить запрос');
  (await request(requestResolutions, 4, [thirdPeer, otherIncomingRequest.actionToken, 'decline'])).resolve({ status:'none' });
  (await request(requests, stalePage + 1, [null])).resolve(favoritePage([]));
  await until(() => shown('Запрос больше недоступен.') &&
    document.activeElement?.textContent === 'Запрос больше недоступен.',
    'Stale incoming request left keyboard focus on a removed action');
  showPage('profile');
  await until(() => !shown('Запрос больше недоступен.'), 'Stale incoming request view did not close');
  showPage('requests');
  const localStalePage = requests.length;
  (await request(requests, localStalePage, [null])).resolve(favoritePage([{ ...localRequest, cancelToken:'stale-local-token' }]));
  await click('Отменить запрос');
  await click('Подтвердить локальную отмену');
  (await request(localCancels, 2, [secondPeer, 'stale-local-token'])).resolve({ status:'none' });
  (await request(requests, localStalePage + 1, [null])).resolve(favoritePage([]));
  await until(() => shown('Запрос больше недоступен.') &&
    document.activeElement?.textContent === 'Запрос больше недоступен.',
    'Stale local cancellation left keyboard focus on a removed action');
  showPage('profile');
  await until(() => !shown('Запрос больше недоступен.'), 'Stale local view did not close');
  showPage('requests');
  const localLockedPage = requests.length;
  (await request(requests, localLockedPage, [null])).resolve(favoritePage([{ ...localRequest, cancelToken:'locked-local-token' }]));
  await click('Отменить запрос');
  await click('Подтвердить локальную отмену');
  (await request(localCancels, 3, [secondPeer, 'locked-local-token'])).resolve({ status:'locked' });
  await until(() => profile().querySelector('button[data-friends-locked-refresh]') === document.activeElement &&
    !shown(secondPeer), 'Locked request action retained its peer or left focus on a removed button');

  const liveReads = [];
  window.desktop.readFriendsConversationUpdates = (...args) => deferred(liveReads, args);
  window.desktop.readFriendsDeliveryStatuses = undefined;
  const previousLivePreview = window.desktop.previewFriendsAttachment;
  window.desktop.previewFriendsAttachment = async () => ({ status:'unavailable' });
  const scroller = document.getElementById('root');
  scroller.classList.add('friends-workspace');
  scroller.style.cssText = 'height: 240px; overflow: auto';
  await enterFriends([{ peerId }]);
  const initialLiveOpen = opens.length;
  await click(peerId);
  const firstCursor = 'live-start-cursor';
  const middleCursor = 'live-middle-cursor';
  const latestCursor = 'live-current-cursor';
  const olderCursor = 'live-existing-older-cursor';
  const liveDeliveryToken = 'live-delivery-token';
  const liveDraftToken = 'live-draft-token';
  const liveSendToken = 'live-send-token';
  const textToSend = 'Send while incoming refresh is pending';
  const replacementDraft = 'Keep writing this draft';
  const pastRows = Array.from({ length: 18 }, (_, offset) => ({ messageId: (offset + 21).toString(16).padStart(64, '0'),
    sequence:18 - offset, text:'Earlier visible row ' + offset }));
  pastRows[0].attachment = { name:'Already downloaded.png', bytes:64, kind:'image', mediaType:'image/png' };
  (await request(opens, initialLiveOpen, [peerId, null])).resolve({ ...firstMessage, peerId, outgoingHistory:true,
    items:pastRows, nextCursor:olderCursor, deliveryToken:liveDeliveryToken, updateCursor:firstCursor,
    draft:textToSend, draftToken:liveDraftToken, sendToken:liveSendToken });
  const initialRefresh = await request(liveReads, 0, [peerId, liveDeliveryToken, firstCursor]);
  check(!shown(noDeliveryRoute), 'A newly opened conversation with unknown route state retained the previous no-route notice');
  check(!messages().querySelector('[aria-label="Ответить"]'), 'A conversation without an authorized reply capability exposed reply actions');
  publishDirectoryChange();
  publishDirectoryChange();
  initialRefresh.resolve({ status:'busy' });
  const oldestNew = await request(liveReads, 1, [peerId, liveDeliveryToken, firstCursor]);
  check(liveReads.length === 2, 'Activity pulses started overlapping live updates');
  const liveSendIndex = conversationSends.length;
  await click('Отправить');
  const liveSend = await request(conversationSends, liveSendIndex, [peerId, textToSend, liveSendToken]);
  (await saveDraft(replacementDraft, liveDraftToken)).resolve({ status:'saved' });
  const sharedLiveMessageId = '5'.repeat(64);
  const ownItem = { messageId:sharedLiveMessageId, direction:'outgoing', sentAtMs:Date.now(), sequence:null,
    deliveryStatus:'queued', text:textToSend };
  liveSend.resolve({ status:'queued', sendToken:'live-rotated-send-token', messageId:sharedLiveMessageId, item:ownItem });
  await until(() => exactDraft(replacementDraft) && messages().textContent.includes(textToSend), 'Sending during live read lost the local outgoing row or replacement draft');
  const editor = draftEditor();
  editor.focus();
  editor.setSelectionRange(2, 7);
  scroller.scrollTop = 0;
  const firstLiveIncoming = { messageId:sharedLiveMessageId, sequence:19, text:'Incoming same ID before the outgoing message' };
  const hiddenLiveMark = marks.length;
  oldestNew.resolve({ status:'ready', items:[firstLiveIncoming],
    changedItems:[{ ...ownItem, deliveryStatus:'read' }], updateCursor:middleCursor, hasMore:true,
    unreadFrom:19, readToken:'live-unread-above-viewport' });
  await until(() => messages().textContent.includes(firstLiveIncoming.text), 'Older unseen live batch was not appended');
  check(messages().querySelector('li.friends-outgoing-message [aria-label="Прочитано"]') &&
    !messages().querySelector('li:not(.friends-outgoing-message) [aria-label="Прочитано"]'),
    'Live read receipt was lost or transferred to a different direction');
  check(messages().textContent.indexOf(firstLiveIncoming.text) < messages().textContent.indexOf(textToSend) &&
    draftEditor() === editor && editor.selectionStart === 2 && editor.selectionEnd === 7 && document.activeElement === editor &&
    scroller.scrollTop < 12, 'Live merge reordered the newer local send or moved focus, caret, or older scroll position');
  await until(() => animationFrames.size, 'Live unread token did not check the viewport');
  repaint();
  await delay(40);
  check(marks.length === hiddenLiveMark && unreadBoundary()?.nextElementSibling?.textContent.includes(firstLiveIncoming.text),
    'Live messages were marked read while the user was viewing older history');

  const newestBatch = await request(liveReads, 2, [peerId, liveDeliveryToken, middleCursor]);
  scroller.scrollTop = scroller.scrollHeight;
  scroller.dispatchEvent(new Event('scroll'));
  await until(() => animationFrames.size, 'Returning to latest did not schedule a live read');
  repaint();
  (await request(marks, hiddenLiveMark, ['live-unread-above-viewport'])).resolve({ status:'marked' });
  await until(() => button(labels.more), 'Marking the visible live message blocked the conversation');
  scroller.scrollTop = scroller.scrollHeight;
  const finalLiveIncoming = { messageId:'6'.repeat(64), sequence:20, text:'Latest live incoming message' };
  const firstLiveMark = marks.length;
  newestBatch.resolve({ status:'ready', items:[finalLiveIncoming, ownItem], updateCursor:latestCursor, hasMore:false,
    unreadFrom:20, readToken:'live-unread-proof' });
  await until(() => messages().textContent.includes(finalLiveIncoming.text), 'Continuation did not display the newest live batch');
  check(messages().querySelector('li.friends-outgoing-message [aria-label="Прочитано"]'),
    'Older authoritative row downgraded an authenticated read receipt');
  check(messages().textContent.split(textToSend).length === 2 && messages().textContent.indexOf(textToSend) <
    messages().textContent.indexOf(finalLiveIncoming.text), 'Catch-up duplicated or misplaced the staged outgoing message');
  check(exactDraft(replacementDraft) && document.activeElement === editor && opens.length === initialLiveOpen + 1,
    'Catch-up changed the draft, moved editor focus or reopened the conversation');
  check(scroller.scrollHeight - scroller.clientHeight - scroller.scrollTop <= 12, 'Catch-up moved away from the latest rows');
  await until(() => animationFrames.size, 'Live unread boundary did not queue a visible-frame mark');
  const openLiveGallery = [...messages().querySelectorAll('button')].find(control =>
    control.textContent.trim() === 'Просмотр изображения');
  check(openLiveGallery, 'The downloaded picture did not offer its normal gallery');
  openLiveGallery.click();
  repaint();
  check(marks.length === firstLiveMark, 'Opening the gallery used a frame queued before its native modal appeared');
  const liveGalleryDialog = await until(() => document.querySelector('dialog.video-dialog:modal'),
    'The existing gallery did not cover the conversation');
  const nextDialog = document.createElement('dialog');
  document.body.append(nextDialog);
  nextDialog.showModal();
  repaint();
  await delay(30);
  check(marks.length === firstLiveMark && unreadBoundary()?.nextElementSibling?.textContent.includes(finalLiveIncoming.text),
    'A frame scheduled before opening the gallery marked its covered conversation read');
  nextDialog.close();
  nextDialog.remove();
  await delay(30);
  repaint();
  check(marks.length === firstLiveMark, 'Closing a nested dialog marked messages read behind the gallery');
  liveGalleryDialog.querySelector('button[aria-label="Закрыть"]').click();
  await until(() => !liveGalleryDialog.isConnected && animationFrames.size, 'Unmounting the gallery did not recheck the waiting read');
  check(exactDraft(replacementDraft), 'Closing the gallery lost the current draft');
  repaint();
  (await request(marks, firstLiveMark, ['live-unread-proof'])).resolve({ status:'marked' });
  await click(labels.more);
  (await request(opens, initialLiveOpen + 1, [peerId, olderCursor])).resolve({ ...history('3', 'Older cursor stayed valid'), peerId });
  await until(() => shown('Older cursor stayed valid') && shown(finalLiveIncoming.text), 'Loading older history discarded the live rows');

  const revokeMarkCount = marks.length;
  const coveringDialog = document.createElement('dialog');
  document.body.append(coveringDialog);
  coveringDialog.showModal();
  scroller.scrollTop = scroller.scrollHeight;
  publishDirectoryChange();
  const blockedLive = await request(liveReads, 3, [peerId, liveDeliveryToken, latestCursor]);
  const blockedIncoming = { messageId:'9'.repeat(64), sequence:21, text:'Unread under modal before revoke' };
  blockedLive.resolve({ status:'ready', items:[blockedIncoming], updateCursor:'live-before-revoke', hasMore:true,
    unreadFrom:21, readToken:'live-waiting-for-modal-before-revoke' });
  await until(() => messages()?.textContent.includes(blockedIncoming.text) && animationFrames.size,
    'Live unread beneath the modal did not schedule its visibility check');
  repaint();
  check(marks.length === revokeMarkCount, 'A covered incoming message was marked before revoke');
  const staleLive = await request(liveReads, 4, [peerId, liveDeliveryToken, 'live-before-revoke']);
  for (const listener of listeners) listener();
  await until(() => !draftEditor(), 'Lock did not close the live conversation');
  coveringDialog.close();
  coveringDialog.remove();
  staleLive.resolve({ status:'ready', items:[{ messageId:'a'.repeat(64), sequence:22, text:'Private stale live row' }],
    updateCursor:'stale-live-cursor', hasMore:true });
  await delay(80);
  repaint();
  check(!shown('Private stale live row') && liveReads.length === 5 && marks.length === revokeMarkCount,
    'Revoked live read rendered, continued loading or filed a stale read mark after closing the modal');
  window.desktop.previewFriendsAttachment = previousLivePreview;
  scroller.classList.remove('friends-workspace');
  scroller.removeAttribute('style');

  await enterFriends([{ peerId }]);
  const replyOpen = opens.length;
  await click(peerId);
  const replyDraftToken = 'reply-draft-token';
  const replySendToken = 'reply-send-token';
  const quotedIncoming = { messageId:'4'.repeat(64), sequence:2, text:'Incoming target ||private spoiler text||' };
  const removedQuotePreview = 'Private quoted excerpt';
  const quotedOutgoing = { ...ownItem, messageId:'8'.repeat(64), text:'Earlier outgoing target',
    replyTo:{ messageId:quotedIncoming.messageId, direction:'incoming', status:'available', preview:removedQuotePreview } };
  const replyBody = '**Reply text** stays editable ||private preview text|| https://preview-privacy.invalid/demo.gif';
  const replyReplacement = 'New draft while reply is committing';
  (await request(opens, replyOpen, [peerId, null])).resolve({ ...firstMessage, peerId, outgoingHistory:true, canReply:true,
    items:[quotedOutgoing, quotedIncoming], draft:replyBody, draftToken:replyDraftToken, sendToken:replySendToken });
  const replyContext = () => profile()?.querySelector('.friends-draft-editor .chat-reply-draft');
  const draftPreview = () => profile()?.querySelector('.friends-draft-editor .chat-compose-preview');
  const previewToggle = () => profile()?.querySelector('.friends-draft-editor .chat-preview-toggle');
  const replyButton = direction => messages()?.querySelector('li[id*="-' + direction + ':"] [aria-label="Ответить"]');
  const messageMenu = () => profile()?.querySelector('.member-context[role="menu"]');
  const menuAction = label => [...(messageMenu()?.querySelectorAll('[role="menuitem"]') ?? [])]
    .find(button => button.textContent === label);
  function contextKey(target, key, shiftKey = false) {
    return !target.dispatchEvent(new KeyboardEvent('keydown', { key, shiftKey, bubbles:true, cancelable:true }));
  }
  async function contextClick(direction) {
    const row = (await until(() => replyButton(direction), 'Missing message row action')).closest('li');
    check(!row.dispatchEvent(new MouseEvent('contextmenu', { clientX:20, clientY:20, bubbles:true, cancelable:true })),
      'Message did not handle the context click');
    return until(messageMenu, 'No message menu');
  }
  const incomingTrigger = await until(() => replyButton('incoming'), 'Authorized incoming reply action is missing');
  incomingTrigger.focus();
  check(contextKey(incomingTrigger, 'F10', true), 'The keyboard did not open the message menu');
  await until(() => document.activeElement === menuAction('Ответить'), 'The message menu did not focus the first command');
  contextKey(messageMenu(), 'Escape');
  await until(() => !messageMenu() && document.activeElement === incomingTrigger, 'Escape did not restore message focus');
  check(contextKey(incomingTrigger, 'ContextMenu'), 'The context-menu key did not work');
  await until(() => document.activeElement === menuAction('Ответить'), 'The reopened message menu did not focus the first command');
  contextKey(messageMenu(), 'ArrowDown');
  check(document.activeElement === menuAction('Скопировать текст'), 'Arrow navigation skipped the copy command');
  menuAction('Скопировать текст').click();
  await until(() => !messageMenu() && document.activeElement === incomingTrigger, 'Copy did not close the menu and restore focus');
  check(clipboardCopies.length === 1 && clipboardCopies[0] === quotedIncoming.text, 'Copy altered the selected message text');
  clipboardUnavailable = true;
  await contextClick('outgoing');
  menuAction('Скопировать текст').click();
  await until(() => shown('Не удалось скопировать текст.'), 'A clipboard failure was not reported');
  check(clipboardCopies.length === 2 && clipboardCopies[1] === quotedOutgoing.text, 'The menu copied text from the wrong row');
  clipboardUnavailable = false;
  await contextClick('incoming');
  menuAction('Ответить').click();
  await until(() => replyContext()?.textContent.includes('Спойлер') && document.activeElement === draftEditor(),
    'Reply selection did not show a safe quote and focus the editor');
  check(!replyContext().textContent.includes('private spoiler text') && exactDraft(replyBody), 'Quote exposed a spoiler or replaced the draft text');
  await import('/src/interface.css');
  await import('/src/membership.css');
  await import('/src/home.css');
  const savesBeforePreview = draftSaves.length;
  const sendsBeforePreview = conversationSends.length;
  draftEditor().setSelectionRange(2, 7);
  previewToggle().focus();
  previewToggle().click();
  await until(() => draftPreview()?.querySelector('strong')?.textContent === 'Reply text', 'Draft preview did not render Markdown');
  check(previewToggle().getAttribute('aria-pressed') === 'true' && draftEditor().readOnly &&
    draftEditor().getAttribute('aria-hidden') === 'true' && draftPreview().querySelector('span.chat-spoiler[aria-expanded="false"]') &&
    !draftPreview().querySelector('a, img, video, iframe, button') && draftPreview().textContent.includes('preview-privacy.invalid') &&
    replyContext() && exactDraft(replyBody), 'Preview changed the quote, draft, or local link and spoiler behavior');
  const previewStyle = getComputedStyle(draftPreview());
  const spoilerStyle = getComputedStyle(draftPreview().querySelector('.chat-spoiler'));
  check(previewStyle.position === 'absolute' && getComputedStyle(draftEditor()).visibility === 'hidden' &&
    spoilerStyle.color === 'rgba(0, 0, 0, 0)' && spoilerStyle.interactivity === 'inert',
    'Preview did not cover the raw editor or protect spoiler text in the styled document');
  draftPreview().focus();
  draftPreview().dispatchEvent(new KeyboardEvent('keydown', { key:'Enter', bubbles:true, cancelable:true }));
  draftPreview().dispatchEvent(new KeyboardEvent('keydown', { key:'Escape', bubbles:true, cancelable:true }));
  await until(() => !draftPreview() && document.activeElement === draftEditor(), 'Escape did not return from preview to the editor');
  check(draftEditor().selectionStart === 2 && draftEditor().selectionEnd === 7 && replyContext() &&
    draftSaves.length === savesBeforePreview && conversationSends.length === sendsBeforePreview,
    'Reviewing a preview changed the text selection, quote, draft persistence, or delivery');
  draftEditor().setSelectionRange(7, 7);
  await until(() => !document.querySelector('.chat-format-toolbar'), 'Collapsed text selection kept the formatting toolbar open');
  draftEditor().dispatchEvent(new KeyboardEvent('keydown', { key:'Escape', bubbles:true, cancelable:true }));
  await until(() => !replyContext() && exactDraft(replyBody) && document.activeElement === draftEditor(), 'Escape changed the reply text or lost editor focus');

  (await until(() => replyButton('outgoing'), 'Authorized outgoing reply action is missing')).click();
  await until(() => replyContext()?.textContent.includes(quotedOutgoing.text), 'Outgoing reply target did not appear');
  const replySendIndex = conversationSends.length;
  check(sendEnter(), 'Enter did not submit the reply');
  const outgoingTarget = { messageId:quotedOutgoing.messageId, direction:'outgoing' };
  (await request(conversationSends, replySendIndex, [peerId, replyBody, replySendToken, outgoingTarget])).resolve({ status:'unavailable' });
  await until(() => shown(queueRejection) && replyContext() && exactDraft(replyBody), 'A rejected reply cleared the local context');
  check(sendEnter(), 'The rejected reply was not retryable');
  const acceptedReply = await request(conversationSends, replySendIndex + 1, [peerId, replyBody, replySendToken, outgoingTarget]);
  (await saveDraft(replyReplacement, replyDraftToken)).resolve({ status:'saved' });
  acceptedReply.resolve({ status:'queued', messageId:'a'.repeat(64), sendToken:'reply-rotated-token' });
  await until(() => !replyContext() && exactDraft(replyReplacement), 'The sent quote did not clear independently of replacement text');

  replyButton('incoming').click();
  await until(() => replyContext(), 'Incoming reply selection was not restored');
  const nextFastRemoval = removals.length;
  await contextClick('incoming');
  menuAction('Удалить сообщение').click();
  await until(removalDialog, 'Ordinary context deletion omitted confirmation');
  check(removals.length === nextFastRemoval, 'Context deletion bypassed confirmation');
  await click('Отмена');
  await until(() => !removalDialog(), 'Cancel did not close context deletion');
  const fastDelete = () => removeButton('Incoming target').dispatchEvent(new MouseEvent('click', { bubbles:true, cancelable:true, shiftKey:true }));
  await contextClick('incoming');
  menuAction('Удалить сообщение').dispatchEvent(new MouseEvent('click', { bubbles:true, cancelable:true, shiftKey:true }));
  const rejectedFast = await request(removals, nextFastRemoval, [peerId, quotedIncoming.messageId]);
  check(!removalDialog(), 'Shift-click displayed the normal confirmation');
  rejectedFast.resolve({ status:'unavailable' });
  await until(() => shown('Не удалось удалить сообщение. Попробуйте ещё раз.') && replyContext() && shown(removedQuotePreview),
    'Failed Shift-click hid the error or lost the quote');
  fastDelete();
  (await request(removals, nextFastRemoval + 1, [peerId, quotedIncoming.messageId])).resolve({ status:'removed' });
  const afterFastDeletion = await request(opens, replyOpen + 1, [peerId, null]);
  await until(() => !shown('Incoming target') && !shown(removedQuotePreview) && shown('Исходное сообщение уже недоступно.'),
    'Confirmed local deletion left the removed text visible in a reply while history reloaded');
  const redactedReply = { ...quotedOutgoing, replyTo:{ messageId:quotedIncoming.messageId, direction:'incoming', status:'unavailable' } };
  afterFastDeletion.resolve({ ...firstMessage, peerId, outgoingHistory:true, canReply:true,
    items:[redactedReply], draft:replyReplacement, draftToken:'reply-new-draft-token', sendToken:'reply-new-send-token' });
  await until(() => !replyContext() && exactDraft(replyReplacement) && !removalDialog(), 'Fast deletion did not clear only the deleted quote');
  await until(() => !shown('Incoming target') && removeButton(quotedOutgoing.text)?.getAttribute('aria-disabled') === null,
    'Shift-delete did not finish reloading the protected conversation');
  const recoveryIndex = conversationSends.length;
  await click('Отправить');
  const recoveredOutgoing = { ...ownItem, messageId:'b'.repeat(64), text:'Earlier quoted message was committed' };
  (await request(conversationSends, recoveryIndex, [peerId, replyReplacement, 'reply-new-send-token'])).resolve({
    status:'recovered', messageId:recoveredOutgoing.messageId, item:recoveredOutgoing, sendToken:'reply-recovery-token',
  });
  await until(() => shown(recoveredOutgoing.text) && shown('Предыдущий ответ уже в очереди.') && exactDraft(replyReplacement),
    'Recovery hid the original reply or cleared the current draft');
  await delay(20);
  check(conversationSends.length === recoveryIndex + 1, 'Recovery silently attempted to send the current draft');
  check(sendEnter(), 'Could not send explicitly after recovery');
  (await request(conversationSends, recoveryIndex + 1, [peerId, replyReplacement, 'reply-recovery-token'])).resolve({
    status:'retry-ready', sendToken:'reply-fresh-retry-token',
  });
  await until(() => shown('Для отправки нажмите «Отправить» ещё раз.') && exactDraft(replyReplacement),
    'A fresh retry token consumed the unsent draft');
  await delay(20);
  check(conversationSends.length === recoveryIndex + 2, 'Retry readiness silently submitted the current draft');
  (await until(() => replyButton('outgoing'), 'Missing remaining reply after Shift-delete')).click();
  await until(() => replyContext(), 'Missing quote before lock');
  previewToggle().click();
  await until(() => draftPreview() && replyContext(), 'Missing preview before lock');
  await contextClick('outgoing');
  const staleCopy = menuAction('Скопировать текст');
  for (const listener of listeners) listener();
  staleCopy.click();
  await until(() => !messageMenu() && !draftPreview() && !replyContext() && !draftEditor(),
    'Protection lock did not clear the message menu, preview, quote and editor');
  check(clipboardCopies.length === 2, 'An open menu copied a message after the history scope was revoked');

  const attachmentSaves = [];
  window.desktop.saveFriendsAttachment = (...args) => deferred(attachmentSaves, args);
  const fileName = '||literal|| **[filename](https://file-preview.invalid/test.png)**';
  const fileItem = { messageId:'7'.repeat(64), text:fileName, sequence:1,
    attachment:{ name:fileName, bytes:2057, mediaType:'image/png', kind:'image' } };
  const fileQuote = { ...history('8', '**Regular message still uses Markdown**').items[0], sequence:2,
    replyTo:{ status:'available', preview:fileName, attachment:true, direction:'incoming', messageId:'9'.repeat(64) } };
  await enterFriends([{ peerId }]);
  const attachmentOpen = opens.length;
  await click(peerId);
  (await request(opens, attachmentOpen, [peerId, null])).resolve({ status:'ready', nextCursor:null, peerId, canReply:true,
    draft:'Attachment reply draft', draftToken:'attachment-draft-token', sendToken:'attachment-send-token', items:[fileQuote, fileItem] });
  const fileCard = () => profile()?.querySelector('.friends-attachment');
  const exportButton = () => fileCard()?.querySelector('button');
  await until(() => exportButton(), 'A verified attachment did not offer its explicit save action');
  check(fileCard().querySelector('bdi').textContent === fileName && fileCard().textContent.includes('3 КБ') &&
    !fileCard().querySelector('img, video, audio, a, [src], [href], [download]') && attachmentSaves.length === 0 &&
    profile().querySelector('.chat-reply-quote .chat-reply-text')?.textContent === fileName &&
    profile().querySelector('.member-message-text strong')?.textContent === 'Regular message still uses Markdown',
    'A filename was parsed, auto-opened, or changed the ordinary message renderer');
  fileCard().closest('li').querySelector('[aria-label="Ответить"]').click();
  await until(() => profile()?.querySelector('.chat-reply-draft .chat-reply-text')?.textContent === fileName,
    'The editor parsed an attachment filename as quote Markdown');

  exportButton().click();
  const cancelledExport = await request(attachmentSaves, 0, [{ peerId, messageId:fileItem.messageId }]);
  exportButton().click();
  check(attachmentSaves.length === 1, 'Pending attachment export accepted a second click');
  cancelledExport.resolve({ status:'cancelled' });
  await until(() => exportButton()?.getAttribute('aria-disabled') !== 'true', 'Cancel did not allow a new save');
  check(!fileCard().querySelector('[role=alert]'), 'Cancelling a save was presented as an error');
  exportButton().click();
  (await request(attachmentSaves, 1, [{ peerId, messageId:fileItem.messageId }])).resolve({ status:'saved' });
  await until(() => fileCard()?.querySelector('[role=status]')?.textContent === 'Файл сохранён.', 'A successful save did not show its status');
  exportButton().click();
  (await request(attachmentSaves, 2, [{ peerId, messageId:fileItem.messageId }])).resolve({ status:'unavailable' });
  await until(() => fileCard()?.querySelector('[role=alert]')?.textContent === 'Не удалось сохранить файл.',
    'An unavailable attachment omitted its safe failure message');
  exportButton().click();
  const staleAttachmentSave = await request(attachmentSaves, 3, [{ peerId, messageId:fileItem.messageId }]);
  for (const clear of listeners) clear();
  staleAttachmentSave.resolve({ status:'saved' });
  await until(() => !fileCard() && !exactDraft('Attachment reply draft'), 'Privacy clear retained the attachment or draft');
  await delay(30);
  check(!shown(fileName) && !shown('Файл сохранён.'), 'A late save response restored protected attachment information');

  delete window.desktop.saveFriendsAttachment;
  await enterFriends([{ peerId }]);
  const withoutSaveOpen = opens.length;
  await click(peerId);
  (await request(opens, withoutSaveOpen, [peerId, null])).resolve({ status:'ready', nextCursor:null, peerId, items:[fileItem] });
  await until(fileCard, 'An attachment without an export capability was hidden');
  check(!exportButton(), 'A save action was offered with no protected export capability');

  const fileQueues = [];
  window.desktop.queueFriendsAttachment = (...args) => deferred(fileQueues, args);
  await enterFriends([{ peerId }]);
  const queueOpen = opens.length;
  await click(peerId);
  const composerDraft = 'Unsent text beside the file picker';
  const queuePage = { status:'ready', nextCursor:null, peerId, canReply:true, draft:composerDraft,
    draftToken:'draft-with-file-picker', sendToken:'send-with-file-picker', items:[fileItem] };
  (await request(opens, queueOpen, [peerId, null])).resolve(queuePage);
  const attachButton = () => profile()?.querySelector('.friends-draft-editor [aria-label="Прикрепить файл"]');
  await until(() => exactDraft(composerDraft), 'The protected draft was not shown');
  check(!attachButton(), 'The picker was exposed without a scoped grant');

  await enterFriends([{ peerId }]);
  const grantedOpen = opens.length;
  await click(peerId);
  (await request(opens, grantedOpen, [peerId, null])).resolve({ ...queuePage, attachmentToken:'pick-one-file' });
  await until(attachButton, 'The trusted attachment grant did not show the picker');
  fileCard().closest('li').querySelector('[aria-label="Ответить"]').click();
  await until(() => replyContext()?.textContent.includes(fileName), 'File picker fixture did not open the quoted reply');
  const draftWritesBeforePicker = draftSaves.length;
  attachButton().click();
  const cancelledPicker = await request(fileQueues, 0, [{ peerId, token:'pick-one-file' }]);
  attachButton().click();
  check(fileQueues.length === 1, 'Concurrent picker requests bypassed the foreground grant guard');
  cancelledPicker.resolve({ status:'cancelled' });
  await until(() => attachButton()?.getAttribute('aria-disabled') !== 'true', 'A cancelled picker did not become available');
  check(!shown('Не удалось добавить файл в очередь.') && exactDraft(composerDraft) && replyContext()?.textContent.includes(fileName) &&
    opens.length === grantedOpen + 1, 'Cancelling a pick changed the draft, reply, or protected history');

  attachButton().click();
  (await request(fileQueues, 1, [{ peerId, token:'pick-one-file' }])).resolve({ status:'queued' });
  const queuedFile = { ...fileItem, messageId:'6'.repeat(64), sequence:null, direction:'outgoing', sentAtMs:Date.now(), deliveryStatus:'queued' };
  (await request(opens, grantedOpen + 1, [peerId, null])).resolve({ ...queuePage, draftToken:'refreshed-draft',
    sendToken:'refreshed-send', attachmentToken:'new-file-picker-grant', items:[queuedFile, fileItem] });
  const sentFileRow = () => profile()?.querySelector('.friends-outgoing-message:has(.friends-attachment)');
  await until(() => sentFileRow() && shown('Файл добавлен в очередь.'), 'A queued file did not refresh the addressed conversation');
  check(sentFileRow().querySelector('bdi')?.textContent === fileName && !sentFileRow().querySelector('a, img, [src], [href]') &&
    !sentFileRow().querySelector('.friends-attachment button') && sentFileRow().querySelector('[aria-label="В очереди"]') &&
    exactDraft(composerDraft) && replyContext()?.textContent.includes(fileName) && draftSaves.length === draftWritesBeforePicker,
    'Queueing parsed the filename, exposed export, changed the status, or rewrote the original draft or reply');

  attachButton().click();
  const stalePicker = await request(fileQueues, 2, [{ peerId, token:'new-file-picker-grant' }]);
  for (const clear of listeners) clear();
  stalePicker.resolve({ status:'queued' });
  await until(() => !attachButton() && !sentFileRow(), 'Privacy clear retained the file picker or protected outgoing history');
  await delay(30);
  check(opens.length === grantedOpen + 2 && !shown('Файл добавлен в очередь.'), 'A stale queue result reopened protected history');

  const attachmentRetries = [];
  window.desktop.retryFriendsAttachment = (...args) => deferred(attachmentRetries, args);
  const expiredFile = { ...queuedFile, deliveryStatus:'expired' };
  const expiredText = { ...expiredFile, messageId:'5'.repeat(64), text:'Expired regular text', attachment:undefined };
  const retryPage = { ...queuePage, items:[expiredFile, expiredText, fileItem] };
  const retryButton = () => [...(profile()?.querySelectorAll('.friends-outgoing-actions button') ?? [])]
    .find(action => action.textContent.trim() === 'Повторить отправку');
  await enterFriends([{ peerId }]);
  const ungrantedRetryOpen = opens.length;
  await click(peerId);
  (await request(opens, ungrantedRetryOpen, [peerId, null])).resolve(retryPage);
  await until(sentFileRow, 'Expired file fixture did not render');
  check(!retryButton(), 'Retry was offered without a scoped grant');

  await enterFriends([{ peerId }]);
  const retryOpen = opens.length;
  await click(peerId);
  (await request(opens, retryOpen, [peerId, null])).resolve({ ...retryPage, attachmentToken:'retry-this-file' });
  await until(retryButton, 'Expired file did not expose a manual retry');
  check(retryButton().closest('li') === sentFileRow() && ![...messages().querySelectorAll('li')].find(row =>
    row.textContent.includes(expiredText.text))?.textContent.includes('Повторить отправку'), 'An ordinary expired text had a file retry action');
  profile().querySelector('li[id*="-incoming:"] [aria-label="Ответить"]').click();
  await until(() => replyContext()?.textContent.includes(fileName), 'Retry fixture did not preserve the active reply');
  const draftsBeforeRetry = draftSaves.length;
  const retryInput = { peerId, messageId:expiredFile.messageId, token:'retry-this-file' };
  retryButton().focus();
  retryButton().click();
  const failedRetry = await request(attachmentRetries, 0, [retryInput]);
  retryButton().click();
  check(attachmentRetries.length === 1, 'Two clicks issued concurrent retries');
  failedRetry.resolve({ status:'unavailable' });
  await until(() => button('Повторить отправку') && shown('Не удалось повторить отправку файла.'), 'Retry failure omitted its safe feedback');
  check(opens.length === retryOpen + 1 && document.activeElement === retryButton(), 'A failure changed the history or lost focus');
  retryButton().click();
  (await request(attachmentRetries, 1, [retryInput])).resolve({ status:'queued' });
  (await request(opens, retryOpen + 1, [peerId, null])).resolve({ ...retryPage, draftToken:'rebased-after-retry',
    sendToken:'send-after-retry', attachmentToken:'new-retry-grant', items:[queuedFile, expiredText, fileItem] });
  const queuedDelivery = () => sentFileRow()?.querySelector('[aria-label="В очереди"]');
  await until(() => queuedDelivery() && document.activeElement === queuedDelivery(), 'A successful retry did not restore focus to delivery status');
  check(!retryButton() && shown('Файл добавлен в очередь.') && exactDraft(composerDraft) &&
    replyContext()?.textContent.includes(fileName) && draftSaves.length === draftsBeforeRetry && fileQueues.length === 3,
    'Retry changed the draft, used the picker, or left a retry for an active attempt');

  await enterFriends([{ peerId }]);
  const staleRetryOpen = opens.length;
  await click(peerId);
  (await request(opens, staleRetryOpen, [peerId, null])).resolve({ ...retryPage, attachmentToken:'retry-this-file' });
  await until(retryButton, 'Missing retry before privacy clear');
  retryButton().click();
  const staleRetry = await request(attachmentRetries, 2, [retryInput]);
  window.dispatchEvent(new Event('blur'));
  staleRetry.resolve({ status:'queued' });
  await until(() => !retryButton() && !sentFileRow(), 'Blur did not clear protected retry state');
  await delay(30);
  check(opens.length === staleRetryOpen + 1 && !shown('Файл добавлен в очередь.'), 'A retry result after blur reopened protected history');

  const previousTextRetry = window.desktop.retryFriendsText;
  window.desktop.retryFriendsText = () => { throw Error('Rendering a retry action must not hand off text'); };
  const retryableText = { ...expiredText, canRetryText:true };
  const textRetryModePage = { ...queuePage, items:[retryableText, fileItem], deliveryToken:'room-text-delivery' };
  await enterFriends([{ peerId }], { ...textRetryModePage, temporaryTextOnly:true, attachmentToken:'obsolete-permanent-picker' });
  const textOnlyHint = 'Через временный Relay можно отправлять только текстовые сообщения.';
  await until(() => shown(textOnlyHint) && button('Отправить') && fileCard(), 'Temporary text-only scope lost the draft, Send, or local history');
  check(exactDraft(composerDraft) && !attachButton() && !retryButton() &&
    !profile().querySelector('[aria-label="Ответить"]'), 'Temporary text-only scope offered a permanent action');
  const roomSendIndex = conversationSends.length;
  button('Отправить').click();
  (await request(conversationSends, roomSendIndex, [peerId, composerDraft, textRetryModePage.sendToken]))
    .resolve({ status:'temporary-devices-unavailable' });
  await until(() => shown('В этой комнате ещё не подтверждён маршрут ко всем устройствам получателя. Текст остался в редакторе.'),
    'Incomplete temporary device set did not explain why the text stayed in the composer');
  check(exactDraft(composerDraft) && !shown('Сообщение добавлено в очередь.'), 'Incomplete temporary send cleared or falsely queued the draft');

  await enterFriends([{ peerId }]);
  const permanentRetryOpen = opens.length;
  await click(peerId);
  (await request(opens, permanentRetryOpen, [peerId, null])).resolve({ ...textRetryModePage, attachmentToken:'new-permanent-picker' });
  await until(() => retryButton()?.closest('li')?.textContent.includes(retryableText.text) && attachButton(),
    'Selecting a permanent route did not restore the eligible text retry and attachment actions');
  check(!shown(textOnlyHint) && exactDraft(composerDraft) && profile().querySelector('[aria-label="Ответить"]'),
    'Permanent route retained the temporary text-only scope');
  window.desktop.retryFriendsText = previousTextRetry;

  const draftRestores = [];
  window.desktop.restoreFriendsPendingTextDraft = (...args) => deferred(draftRestores, args);
  const authorizationText = { ...expiredText, canRetryText: undefined, deliveryStatus:'authorization-required', text:'Private text awaiting device confirmation' };
  const draftRestorePage = { ...textRetryModePage, items:[authorizationText, fileItem], draft:'',
    draftToken:'authorization-draft', sendToken:'authorization-send', temporaryTextOnly:true };
  await enterFriends([{ peerId }], draftRestorePage);
  const restoreDraftButton = () => button('Вернуть в черновик');
  await until(() => restoreDraftButton() && exactDraft(''), 'An unsent temporary message did not offer to move to the empty draft');
  (await saveDraft('Keep this draft', draftRestorePage.draftToken)).resolve({ status:'saved' });
  restoreDraftButton().click();
  await until(() => shown('Чтобы вернуть сообщение, освободите черновик.'), 'The composer does not explain the existing draft');
  check(draftRestores.length === 0 && exactDraft('Keep this draft'), 'An unsaved or existing input reached protected recovery');
  (await saveDraft('', draftRestorePage.draftToken)).resolve({ status:'saved' });
  await delay(30);
  const sendsBeforeRecovery = conversationSends.length;
  const savesBeforeRecovery = draftSaves.length;
  restoreDraftButton().click();
  const draftRecovery = await request(draftRestores, 0, [{
    peerId, messageId:authorizationText.messageId, token:draftRestorePage.deliveryToken, draftToken:draftRestorePage.draftToken,
  }]);
  check(draftEditor().readOnly, 'A draft could be overwritten by typing while restored text is being committed');
  draftRecovery.resolve({ status:'restored', draft:authorizationText.text, draftToken:'restored-draft', sendToken:'restored-send' });
  await until(() => exactDraft(authorizationText.text) && document.activeElement === draftEditor() && !restoreDraftButton(),
    'The committed draft did not replace the retired pending row and receive focus');
  check(draftSaves.length === savesBeforeRecovery && conversationSends.length === sendsBeforeRecovery,
    'Restoring text was echoed through autosave or handed off to a relay');
  await enterFriends([{ peerId }], draftRestorePage);
  await until(restoreDraftButton, 'Missing recoverable text after reopening the fixture');
  const reloadOpen = opens.length;
  const restoreInput = {
    peerId, messageId:authorizationText.messageId, token:draftRestorePage.deliveryToken, draftToken:draftRestorePage.draftToken,
  };
  restoreDraftButton().click();
  (await request(draftRestores, 1, [restoreInput])).resolve({ status:'reload-required' });
  (await request(opens, reloadOpen, [peerId, null])).resolve({ ...draftRestorePage, draft:authorizationText.text,
    draftToken:'fresh-draft-after-commit', sendToken:'fresh-send-after-commit', items:[fileItem] });
  await until(() => exactDraft(authorizationText.text) && !restoreDraftButton(),
    'An ambiguous commit did not reload the same conversation with its durable draft');

  await enterFriends([{ peerId }], draftRestorePage);
  await until(restoreDraftButton, 'Missing draft action before foreground revocation');
  restoreDraftButton().click();
  const blurredRecovery = await request(draftRestores, 2, [restoreInput]);
  const draftRestoreArchiveIndex = lists.length;
  window.dispatchEvent(new Event('blur'));
  await until(() => !draftEditor() && button(labels.open), 'Blur left a private draft or its write lock active');
  await openPeers(draftRestoreArchiveIndex, [peerId]);
  blurredRecovery.resolve({ status:'restored', draft:'Must never appear after blur', draftToken:'stale-draft', sendToken:'stale-send' });
  await delay(30);
  check(!draftEditor() && !shown('Must never appear after blur'), 'An obsolete restore response reopened another view');
  const expiredRestoreReads = [];
  const expiredRestoreUpdates = [];
  const previousRestoreUpdates = window.desktop.readFriendsConversationUpdates;
  window.desktop.readFriendsDeliveryStatuses = (...args) => deferred(expiredRestoreReads, args);
  window.desktop.readFriendsConversationUpdates = (...args) => deferred(expiredRestoreUpdates, args);
  const provenExpired = { ...expiredText, messageId:'6'.repeat(64), text:'Expired before any device copy was staged' };
  const unconfirmedText = { ...expiredText, messageId:'7'.repeat(64), deliveryStatus:'delivery-uncertain', text:'Unknown retired delivery' };
  const routeLostPage = { ...draftRestorePage, items:[provenExpired, expiredText, unconfirmedText], deliveryRouteMissing:true,
    temporaryTextOnly:undefined, sendToken:undefined, updateCursor:'restore-expired-start' };
  const restoredFromPoll = { status:'ready', items:[
    { messageId:provenExpired.messageId, deliveryStatus:'expired', canRestoreDraft:true },
    { messageId:unconfirmedText.messageId, deliveryStatus:'expired', canRestoreDraft:true, canRetryText:true },
  ] };
  const expiryPoll = [peerId, routeLostPage.deliveryToken, routeLostPage.items.map(item => item.messageId)];
  await enterFriends([{ peerId }], routeLostPage);
  await until(() => shown(noDeliveryRoute) && exactDraft('') && shown(unconfirmedText.text), 'Missing route hid the local conversation or draft');
  check(!restoreDraftButton() && !retryButton(), 'Expired or unconfirmed status alone exposed a draft action or retry');
  (await request(expiredRestoreReads, 0, expiryPoll)).resolve(restoredFromPoll);
  const expiredRestoreAction = await until(restoreDraftButton, 'An exact expired delivery fact did not expose Return to draft after route loss');
  check(expiredRestoreAction.closest('li').textContent.includes(provenExpired.text) &&
    [...profile().querySelectorAll('button')].filter(action => action.textContent.trim() === 'Вернуть в черновик').length === 1 &&
    !retryButton() && messages().querySelector('[aria-label="Доставка не подтверждена"]'),
    'An older expired fact made an unconfirmed copy actionable');
  (await request(expiredRestoreUpdates, 0, [peerId, routeLostPage.deliveryToken, routeLostPage.updateCursor])).resolve({
    status:'ready', items:[], changedItems:[provenExpired], updateCursor:'restore-expired-next', hasMore:false,
  });
  await until(() => !restoreDraftButton(), 'A live timeline update did not clear the obsolete restore capability');

  publishDirectoryChange();
  (await request(expiredRestoreReads, 1, expiryPoll)).resolve(restoredFromPoll);
  await until(restoreDraftButton, 'A new exact restore capability did not appear');
  const sendsBeforeExpiredRestore = conversationSends.length;
  const savesBeforeExpiredRestore = draftSaves.length;
  restoreDraftButton().click();
  (await request(draftRestores, 3, [{
    peerId, messageId:provenExpired.messageId, token:routeLostPage.deliveryToken, draftToken:routeLostPage.draftToken,
  }])).resolve({ status:'restored', draft:provenExpired.text, draftToken:'restored-expired-draft' });
  await until(() => exactDraft(provenExpired.text) && document.activeElement === draftEditor() && !restoreDraftButton(),
    'Explicit expired restore did not focus the draft and retire the original timeline row');
  check(!messages().textContent.includes(provenExpired.text) && shown(noDeliveryRoute) && !retryButton() &&
    conversationSends.length === sendsBeforeExpiredRestore && draftSaves.length === savesBeforeExpiredRestore,
    'Restoring after route loss changed delivery eligibility, autosaved, or sent the text');
  window.desktop.readFriendsDeliveryStatuses = undefined;
  window.desktop.readFriendsConversationUpdates = previousRestoreUpdates;
  delete window.desktop.restoreFriendsPendingTextDraft;

  const previewRequests = [];
  window.desktop.previewFriendsAttachment = (...args) => deferred(previewRequests, args);
  let blobUrls = 0;
  const originalCreateObjectURL = URL.createObjectURL;
  URL.createObjectURL = function(blob) {
    blobUrls++;
    return originalCreateObjectURL.call(URL, blob);
  };
  const previewBytes = () => Uint8Array.from(atob('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII='), char => char.charCodeAt(0));
  const jpegName = 'image.JPEG';
  const genericImage = { ...fileItem, messageId:'3'.repeat(64), sequence:2, text:jpegName,
    attachment:{ ...fileItem.attachment, name:jpegName, kind:'file', mediaType:'application/octet-stream' } };
  const unsupportedImage = { ...fileItem, messageId:'4'.repeat(64), sequence:3, text:'image.gif',
    attachment:{ ...fileItem.attachment, name:'image.gif', mediaType:'image/gif' } };
  const largeImage = { ...fileItem, messageId:'2'.repeat(64), sequence:4,
    attachment:{ ...fileItem.attachment, bytes:16 * 1024 * 1024 + 1 } };
  const legacyFileItem = { ...fileItem, attachment:{ ...fileItem.attachment, kind:'file' } };
  const previewPage = { ...queuePage, items:[largeImage, unsupportedImage, genericImage, legacyFileItem] };
  const attachmentRow = item => [...(messages()?.querySelectorAll('li') ?? [])]
    .find(row => row.id.endsWith('-' + (item.direction ?? 'incoming') + ':' + item.messageId));
  const previewToggleFor = item => attachmentRow(item)?.querySelector('.friends-attachment-actions button[aria-expanded]');
  const previewImage = () => profile()?.querySelector('.friends-attachment-preview');
  await enterFriends([{ peerId }]);
  const mediaOpen = opens.length;
  await click(peerId);
  (await request(opens, mediaOpen, [peerId, null])).resolve(previewPage);
  await until(() => previewToggleFor(fileItem) && previewToggleFor(genericImage), 'Eligible bounded incoming images did not offer preview');
  check(!previewToggleFor(largeImage) && !previewToggleFor(unsupportedImage) && !previewImage() && previewRequests.length === 0,
    'The renderer offered unsupported preview or fetched it before an explicit action');
  previewToggleFor(fileItem).click();
  const wrongType = previewBytes();
  (await request(previewRequests, 0, [{ peerId, messageId:fileItem.messageId }])).resolve({ status:'ready', mediaType:'image/svg+xml', bytes:wrongType.buffer });
  await until(() => shown('Не удалось загрузить изображение.') && wrongType.every(byte => byte === 0), 'Unexpected image MIME was not rejected and cleared');
  check(!previewImage(), 'Unsupported media became a preview');
  previewToggleFor(fileItem).click();
  const png = previewBytes();
  (await request(previewRequests, 1, [{ peerId, messageId:fileItem.messageId }])).resolve({ status:'ready', mediaType:'image/png', bytes:png.buffer });
  await until(() => previewImage()?.naturalWidth === 1 && png.every(byte => byte === 0), 'Verified image did not render or release the incoming byte buffer');
  const firstImage = previewImage();
  check(firstImage.src.startsWith('data:image/png;base64,') && firstImage.alt === fileName &&
    previewToggleFor(fileItem).getAttribute('aria-expanded') === 'true', 'Preview lost its bounded local source or plain filename');

  previewToggleFor(genericImage).click();
  const secondPreview = await request(previewRequests, 2, [{ peerId, messageId:genericImage.messageId }]);
  check(!firstImage.hasAttribute('src') && !previewImage(), 'Selecting a different image left the old preview source active');
  secondPreview.resolve({ status:'ready', mediaType:'image/png', bytes:previewBytes().buffer });
  await until(() => previewImage()?.alt === jpegName, 'Selected generic raster filename did not preview');
  const secondImage = previewImage();
  previewToggleFor(genericImage).click();
  await until(() => !previewImage() && !secondImage.hasAttribute('src'), 'Closing the preview did not discard its image source');

  previewToggleFor(fileItem).click();
  const blurredPreview = await request(previewRequests, 3, [{ peerId, messageId:fileItem.messageId }]);
  const staleBytes = previewBytes();
  window.dispatchEvent(new Event('blur'));
  blurredPreview.resolve({ status:'ready', mediaType:'image/png', bytes:staleBytes.buffer });
  await until(() => !previewToggleFor(fileItem) && staleBytes.every(byte => byte === 0), 'Late sensitive preview bytes survived blur');
  check(!previewImage(), 'A late successful preview restored an image after blur');

  await enterFriends([{ peerId }]);
  const removePreviewOpen = opens.length;
  await click(peerId);
  (await request(opens, removePreviewOpen, [peerId, null])).resolve(previewPage);
  (await until(() => previewToggleFor(fileItem), 'Missing preview before deletion')).click();
  (await request(previewRequests, 4, [{ peerId, messageId:fileItem.messageId }])).resolve({ status:'ready', mediaType:'image/png', bytes:previewBytes().buffer });
  const removedImage = await until(previewImage, 'Missing image before deletion');
  const imageRemovalIndex = removals.length;
  attachmentRow(fileItem).querySelector('[aria-label="Удалить сообщение"]').dispatchEvent(new MouseEvent('click', {
    bubbles:true, cancelable:true, shiftKey:true,
  }));
  (await request(removals, imageRemovalIndex, [peerId, fileItem.messageId])).resolve({ status:'removed' });
  await until(() => !previewImage() && !removedImage.hasAttribute('src'), 'Deleting the row retained rendered image data');
  (await request(opens, removePreviewOpen + 1, [peerId, null])).resolve({ ...previewPage, items:previewPage.items.filter(item => item !== legacyFileItem) });

  (await until(() => previewToggleFor(genericImage), 'Remaining preview action did not recover after deletion')).click();
  (await request(previewRequests, 5, [{ peerId, messageId:genericImage.messageId }])).resolve({ status:'ready', mediaType:'image/png', bytes:previewBytes().buffer });
  const lockedImage = await until(previewImage, 'Missing image before lock');
  for (const clear of listeners) clear();
  await until(() => !previewImage() && !lockedImage.hasAttribute('src'), 'Privacy lock retained rendered image data');

  await enterFriends([{ peerId }]);
  const unmountOpen = opens.length;
  await click(peerId);
  const outgoingImageName = 'Sent [image](https://file-preview.invalid/outgoing.png)';
  const outgoingImage = { ...queuedFile, messageId:fileItem.messageId, text:outgoingImageName,
    attachment:{ ...legacyFileItem.attachment, name:outgoingImageName } };
  (await request(opens, unmountOpen, [peerId, null])).resolve({ ...previewPage, outgoingHistory:true,
    items:[outgoingImage, ...previewPage.items] });
  (await until(() => previewToggleFor(fileItem), 'Preview action did not return after reopening')).click();
  (await request(previewRequests, 6, [{ peerId, messageId:fileItem.messageId }])).resolve({ status:'ready', mediaType:'image/png', bytes:previewBytes().buffer });
  const incomingImage = await until(previewImage, 'Incoming image disappeared beside the equal outgoing identifier');
  check(incomingImage.closest('li') === attachmentRow(fileItem) && previewToggleFor(outgoingImage)?.getAttribute('aria-expanded') === 'false',
    'Incoming image expanded the outgoing row with the same identifier');
  previewToggleFor(outgoingImage).click();
  const outgoingPreviewAddress = { peerId, messageId:fileItem.messageId, direction:'outgoing' };
  const unavailableOutgoingPreview = await request(previewRequests, 7, [outgoingPreviewAddress]);
  check(!incomingImage.hasAttribute('src') && !previewImage() && previewToggleFor(fileItem).getAttribute('aria-expanded') === 'false',
    'Switching equal identifiers left the incoming source or expansion active');
  unavailableOutgoingPreview.resolve({ status:'unavailable' });
  await until(() => attachmentRow(outgoingImage)?.querySelector('.friends-attachment [role=alert]'), 'Unavailable outgoing preview omitted its row feedback');
  check(!attachmentRow(fileItem)?.querySelector('.friends-attachment [role=alert]'), 'Outgoing failure affected the incoming row');
  previewToggleFor(outgoingImage).click();
  (await request(previewRequests, 8, [outgoingPreviewAddress])).resolve({ status:'ready', mediaType:'image/png', bytes:previewBytes().buffer });
  const sentPreview = await until(() => previewImage()?.naturalWidth === 1 && previewImage(), 'Outgoing image did not decode');
  check(sentPreview.closest('li') === attachmentRow(outgoingImage) && sentPreview.src.startsWith('data:image/png;base64,') &&
    sentPreview.alt === outgoingImageName && !attachmentRow(outgoingImage)?.querySelector('a[href]'),
    'Outgoing preview was not restricted to the authorized row and a local source');
  const outgoingRemovalIndex = removals.length;
  attachmentRow(outgoingImage).querySelector('[aria-label="Удалить сообщение"]').dispatchEvent(new MouseEvent('click', {
    bubbles:true, cancelable:true, shiftKey:true,
  }));
  (await request(removals, outgoingRemovalIndex, [peerId, fileItem.messageId, 'outgoing'])).resolve({ status:'removed' });
  await until(() => !previewImage() && !sentPreview.hasAttribute('src'), 'Deleting the outgoing image retained its preview source');
  (await request(opens, unmountOpen + 1, [peerId, null])).resolve(previewPage);
  (await until(() => previewToggleFor(fileItem), 'Deleting outgoing history hid the distinct incoming attachment')).click();
  (await request(previewRequests, 9, [{ peerId, messageId:fileItem.messageId }])).resolve({ status:'ready', mediaType:'image/png', bytes:previewBytes().buffer });
  const lastImage = await until(previewImage, 'Missing preview before leaving Friends');
  showPage('profile');
  await until(() => !previewImage() && !lastImage.hasAttribute('src'), 'Leaving Friends did not release the active preview');

  const thumbnailImages = () => [...(messages()?.querySelectorAll('.friends-attachment-thumbnail') ?? [])];
  const thumbRequests = previewRequests.length;
  const outgoingThumbnail = { ...outgoingImage, attachment:{ ...outgoingImage.attachment, kind:'image' } };
  const olderThumbs = ['a','b','c'].map(digit => ({ ...fileItem, messageId:digit.repeat(64) }));
  const thumbnailPage = { ...previewPage, items:[fileItem, outgoingThumbnail, ...olderThumbs, genericImage] };
  await enterFriends([{ peerId }]);
  const thumbOpen = opens.length;
  await click(peerId);
  (await request(opens, thumbOpen, [peerId, null])).resolve(thumbnailPage);
  const firstThumb = await request(previewRequests, thumbRequests, [{ peerId, messageId:fileItem.messageId, thumbnail:true }]);
  check(previewRequests.length === thumbRequests + 1 && thumbnailImages().length === 0,
    'Automatic thumbnail requests overlapped');
  const thumbnailPNG = previewBytes();
  firstThumb.resolve({ status:'ready', mediaType:'image/png', bytes:thumbnailPNG.buffer });
  await until(() => thumbnailImages()[0]?.naturalWidth === 1 && thumbnailPNG.every(byte => byte === 0),
    'Verified thumbnail did not render or release its byte buffer');
  const inline = thumbnailImages()[0];
  check(inline.closest('li') === attachmentRow(fileItem) && inline.src.startsWith('data:image/png;base64,'),
    'Thumbnail used the wrong direction row or a nonlocal source');
  const tooWide = previewBytes();
  new DataView(tooWide.buffer).setUint32(16, 289);
  (await request(previewRequests, thumbRequests + 1, [{ ...outgoingPreviewAddress, thumbnail:true }]))
    .resolve({ status:'ready', mediaType:'image/png', bytes:tooWide.buffer });
  await until(() => tooWide.every(byte => byte === 0), 'Rejected oversized thumbnail retained data');
  (await request(previewRequests, thumbRequests + 2, [{ peerId, messageId:olderThumbs[0].messageId, thumbnail:true }]))
    .resolve({ status:'unavailable' });
  (await request(previewRequests, thumbRequests + 3, [{ peerId, messageId:olderThumbs[1].messageId, thumbnail:true }]))
    .resolve({ status:'none' });
  await delay(70);
  check(thumbnailImages().length === 1 && !attachmentRow(outgoingThumbnail).querySelector('.friends-attachment-thumbnail') &&
    previewRequests.length === thumbRequests + 4, 'The automatic lane exceeded four rows or retried unavailable images');

  const imageThumbnails = () => button('Миниатюры фото и видео');
  check(imageThumbnails()?.getAttribute('aria-pressed') === 'true', 'Thumbnail display lacked its session control');
  imageThumbnails().click();
  await until(() => !thumbnailImages().length && !inline.hasAttribute('src'), 'Turning off thumbnails retained image data');
  showPage('profile');
  await enterFriends([{ peerId }]);
  const reenterThumbnails = opens.length;
  await click(peerId);
  (await request(opens, reenterThumbnails, [peerId, null])).resolve(thumbnailPage);
  await until(() => imageThumbnails()?.getAttribute('aria-pressed') === 'false',
    'Leaving and returning to Paw forgot the session thumbnail preference');
  check(previewRequests.length === thumbRequests + 4, 'The muted thumbnail lane resumed before explicit reactivation');
  previewToggleFor(fileItem).click();
  (await request(previewRequests, thumbRequests + 4, [{ peerId, messageId:fileItem.messageId }]))
    .resolve({ status:'ready', mediaType:'image/png', bytes:previewBytes().buffer });
  await until(() => previewImage()?.naturalWidth === 1, 'Disabling automatic thumbnails blocked the original preview');
  previewToggleFor(fileItem).click();
  imageThumbnails().click();
  const interruptedThumb = await request(previewRequests, thumbRequests + 5, [{ peerId, messageId:fileItem.messageId, thumbnail:true }]);
  previewToggleFor(fileItem).click();
  const priorityPreview = await request(previewRequests, thumbRequests + 6, [{ peerId, messageId:fileItem.messageId }]);
  interruptedThumb.resolve({ status:'unavailable' });
  await delay(40);
  check(previewRequests.length === thumbRequests + 7, 'Automatic thumbnails resumed before closing the manual preview');
  priorityPreview.resolve({ status:'ready', mediaType:'image/png', bytes:previewBytes().buffer });
  await until(() => previewImage()?.naturalWidth === 1, 'An active thumbnail delayed the manual preview');
  previewToggleFor(fileItem).click();
  const lateThumb = await request(previewRequests, thumbRequests + 7, [{ peerId, messageId:fileItem.messageId, thumbnail:true }]);
  const latePNG = previewBytes();
  window.dispatchEvent(new Event('blur'));
  lateThumb.resolve({ status:'ready', mediaType:'image/png', bytes:latePNG.buffer });
  await until(() => !thumbnailImages().length && !imageThumbnails() && latePNG.every(byte => byte === 0),
    'A thumbnail response after blur restored the history or retained its buffer');
  check(blobUrls === 0, 'A protected preview used Chromium Blob storage');
  URL.createObjectURL = originalCreateObjectURL;

  const downloadRequests = [];
  const attachmentReads = [];
  window.desktop.requestFriendsAttachmentDownload = (...args) => deferred(downloadRequests, args);
  window.desktop.saveFriendsAttachment = (...args) => deferred(attachmentSaves, args);
  window.desktop.readFriendsConversationUpdates = (...args) => deferred(attachmentReads, args);
  const remoteImage = { ...fileItem, attachmentDownload:'remote' };
  const expiredDownload = { ...genericImage, attachmentDownload:'expired' };
  const timedFile = { ...genericImage, messageId:'6'.repeat(64), attachmentDownload:'remote' };
  const olderFiles = Array.from({ length:18 }, (_, index) => ({ ...expiredDownload, messageId:(300 + index).toString(16).padStart(64, '0'),
    ...(index === 1 || index === 2 ? { attachmentRecoveryAvailable:true, attachmentExpiresAtMs:Date.now() - 1000 } : {}) }));
  const recoverable = olderFiles[1];
  const expiringRecovery = olderFiles[2];
  const remoteRows = [remoteImage, expiredDownload, timedFile, ...olderFiles];
  const firstAttachmentIds = remoteRows.slice(0, 20).map(row => row.messageId);
  const remainingAttachmentIds = remoteRows.slice(20).map(row => row.messageId);
  const attachmentToken = 'download-delivery-scope';
  const attachmentCursor = 'download-update-cursor';
  const downloadButton = row => [...(attachmentRow(row)?.querySelectorAll('.friends-attachment-actions button') ?? [])]
    .find(control => control.textContent === 'Загрузить файл');
  const recoveryButton = row => [...(attachmentRow(row)?.querySelectorAll('.friends-attachment-actions button') ?? [])]
    .find(control => control.textContent === 'Запросить копию');
  const saveButtonFor = row => [...(attachmentRow(row)?.querySelectorAll('.friends-attachment-actions button') ?? [])]
    .find(control => control.textContent === 'Сохранить файл');
  const downloadStatus = row => attachmentRow(row)?.querySelector('.friends-attachment [role=status]')?.textContent;
  const noLocalActions = row => !previewToggleFor(row) && !saveButtonFor(row);
  await enterFriends([{ peerId }]);
  const remoteOpen = opens.length;
  const beforeLocalPreview = previewRequests.length;
  await click(peerId);
  (await request(opens, remoteOpen, [peerId, null])).resolve({ ...queuePage, items:remoteRows,
    deliveryToken:attachmentToken, updateCursor:attachmentCursor });
  const firstAvailability = await request(attachmentReads, 0, [peerId, attachmentToken, attachmentCursor, firstAttachmentIds]);
  check(downloadButton(remoteImage) && noLocalActions(remoteImage) && noLocalActions(expiredDownload) && !downloadButton(expiredDownload) &&
    !recoveryButton(expiredDownload) && !recoveryButton(remoteImage) && recoveryButton(recoverable) && noLocalActions(recoverable) &&
    downloadStatus(expiredDownload) === 'Срок загрузки файла истёк.' && previewRequests.length === beforeLocalPreview,
    'A deferred or expired attachment exposed locally available actions');
  firstAvailability.resolve({ status:'ready', items:[], changedItems:[{ ...remoteImage, attachmentThumbnailAvailable:true }],
    hasMore:false, updateCursor:attachmentCursor });
  const lastAttachment = olderFiles.at(-1);
  (await request(attachmentReads, 1, [peerId, attachmentToken, attachmentCursor, remainingAttachmentIds]))
    .resolve({ status:'ready', items:[], changedItems:[{ ...lastAttachment, attachmentDownload:'remote',
      attachmentExpiresAtMs:Date.now() + 20_000 }], hasMore:false, updateCursor:attachmentCursor });
  await until(() => downloadButton(lastAttachment), 'The last initial readback did not commit before the download action');
  const receivedThumbnail = Uint8Array.fromBase64('${jpeg.toString("base64")}');
  (await request(previewRequests, beforeLocalPreview, [{ peerId, messageId:remoteImage.messageId, thumbnail:true }]))
    .resolve({ status:'ready', mediaType:'image/jpeg', bytes:receivedThumbnail.buffer });
  await until(() => attachmentRow(remoteImage)?.querySelector('.friends-attachment-thumbnail')?.naturalWidth === 8 &&
    receivedThumbnail.every(byte => byte === 0), 'The authenticated JPEG did not render before original download');
  check(downloadRequests.length === 0 && noLocalActions(remoteImage),
    'A received thumbnail fetched or unlocked the original');
  downloadButton(remoteImage).focus();
  downloadButton(remoteImage).click();
  const queuedDownload = await request(downloadRequests, 0, [{ peerId, messageId:remoteImage.messageId }]);
  downloadButton(remoteImage).click();
  check(downloadRequests.length === 1, 'Repeated download action duplicated the protected request');
  queuedDownload.resolve({ status:'queued' });
  await until(() => downloadStatus(remoteImage) === 'Файл в очереди на загрузку.', 'Queued download did not show its scoped status');
  check(noLocalActions(remoteImage) && !downloadButton(remoteImage) && document.activeElement === attachmentRow(remoteImage),
    'Queue acknowledgement exposed bytes, left a repeated action, or lost the row focus');

  recoveryButton(recoverable).focus();
  recoveryButton(recoverable).click();
  const queuedRecovery = await request(downloadRequests, 1, [{ peerId, messageId:recoverable.messageId, recover:true }]);
  recoveryButton(recoverable).click();
  check(downloadRequests.length === 2, 'Repeated recovery action duplicated the protected request');
  queuedRecovery.resolve({ status:'recovering', expiresAtMs:Date.now() + 20_000 });
  await until(() => downloadStatus(recoverable) === 'Запрос копии в очереди.', 'Recovery acknowledgement did not show a pending request');
  check(noLocalActions(recoverable) && !downloadButton(recoverable) && !recoveryButton(recoverable) &&
    document.activeElement === attachmentRow(recoverable), 'A recovery request exposed bytes, kept its button or lost focus');

  recoveryButton(expiringRecovery).click();
  (await request(downloadRequests, 2, [{ peerId, messageId:expiringRecovery.messageId, recover:true }]))
    .resolve({ status:'recovering', expiresAtMs:Date.now() + 500 });
  await until(() => downloadStatus(expiringRecovery) === 'Запрос копии в очереди.', 'Second recovery never reached a pending state');
  publishDirectoryChange();
  const completedCursor = 'download-complete-cursor';
  const deadline = Date.now() + 180;
  const alternate = { ...olderFiles[0], attachmentDownload:'queued', attachmentRequestExpiresAtMs:deadline,
    attachmentExpiresAtMs:deadline + 20_000 };
  const recoveredCopy = { ...genericImage, messageId:recoverable.messageId };
  (await request(attachmentReads, 2, [peerId, attachmentToken, attachmentCursor, firstAttachmentIds])).resolve({
    status:'ready', items:[], changedItems:[fileItem, { ...timedFile, attachmentExpiresAtMs:deadline }, alternate, recoveredCopy],
    hasMore:false, updateCursor:completedCursor,
  });
  (await request(attachmentReads, 3, [peerId, attachmentToken, completedCursor, remainingAttachmentIds]))
    .resolve({ status:'ready', items:[], hasMore:false, updateCursor:completedCursor });
  (await request(previewRequests, beforeLocalPreview + 1, [{ peerId, messageId:remoteImage.messageId, thumbnail:true }]))
    .resolve({ status:'ready', mediaType:'image/png', bytes:previewBytes().buffer });
  await until(() => previewToggleFor(remoteImage) && saveButtonFor(remoteImage) && thumbnailImages()[0]?.naturalWidth === 1,
    'A locally completed download failed to restore verified image actions');
  check(saveButtonFor(recoverable) && !recoveryButton(recoverable), 'A recovered copy did not become locally available from history');
  await until(() => downloadStatus(timedFile) === 'Срок загрузки файла истёк.', 'The pending attachment did not expire locally');
  check(downloadButton(alternate) && noLocalActions(alternate), 'A live alternate copy did not allow a new download selection');
  check(!downloadButton(timedFile) && noLocalActions(timedFile) && attachmentReads.length === 4,
    'The expiry timer exposed attachment bytes or started a new IPC request');
  await until(() => recoveryButton(expiringRecovery), 'An expired recovery request did not return to the explicit copy action');
  check(noLocalActions(expiringRecovery) && downloadRequests.length === 3 && attachmentReads.length === 4,
    'Recovery expiry exposed attachment bytes or started another IPC request');
  const downloadedSave = attachmentSaves.length;
  saveButtonFor(remoteImage).click();
  (await request(attachmentSaves, downloadedSave, [{ peerId, messageId:remoteImage.messageId }])).resolve({ status:'cancelled' });

  const literalTitle = 'When? **Literal title**';
  const literalOption = '[Tuesday](https://private-options.invalid/tuesday)';
  const checklistLabel = '<img src="https://private-list.invalid/mixed">';
  const pollOptions = [{ id:'opaque-choice-a', label:literalOption }, { id:'opaque-choice-b', label:'Thursday' }];
  const interactiveRow = (name, text, interactive, metadata = {}) => ({
    messageId:name.repeat(64), sequence:5, text, interactive, ...metadata,
  });
  const hiddenPoll = interactiveRow('a', literalTitle, { kind:'poll', status:'open', options:pollOptions,
    own:{ status:'choice', choiceId:'opaque-choice-a' }, partial:true });
  const closedPoll = interactiveRow('b', 'Closed root', { kind:'poll', status:'closed', options:pollOptions,
    own:{ status:'conflict' }, tally:{ options:[{ choiceId:'opaque-choice-a', votes:0 }, { choiceId:'opaque-choice-b', votes:1 }],
      votingProfiles:1, conflictingProfiles:1 } }, { direction:'outgoing', sequence:null, deliveryStatus:'queued', sentAtMs:Date.now() });
  const cutoff = interactiveRow('c', 'Closure awaiting dependencies', { kind:'poll', status:'closing-pending' });
  const fork = interactiveRow('d', 'Checklist with conflicting history', { kind:'checklist', status:'history-conflict' });
  const checklist = interactiveRow('e', 'Private checklist title', { kind:'checklist', status:'ready', partial:true, items:[
    { id:'locally-displayed-item-1', label:{ status:'value', text:'Packed' }, mark:'checked' },
    { id:'locally-displayed-item-2', label:{ status:'conflict', texts:[checklistLabel, 'Alternate label'] }, mark:'conflict' },
  ] });
  const budget = interactiveRow('f', 'Local limit reached', { kind:'checklist', status:'capacity-incomplete' });
  const editable = interactiveRow('8', 'Editable poll', { kind:'poll', status:'open', options:pollOptions });
  const regular = history('1', '**Ordinary Markdown still works**').items[0];
  const displayCard = row => [...(messages()?.querySelectorAll('li') ?? [])]
    .find(item => item.id.endsWith(':' + row.messageId))?.querySelector('.friends-interactive-card');
  const interactiveReads = [];
  const interactiveActions = [];
  const interactiveCreations = [];
  window.desktop.readFriendsConversationUpdates = (...args) => deferred(interactiveReads, args);
  window.desktop.actOnFriendsInteractiveMessage = (...args) => deferred(interactiveActions, args);
  window.desktop.createFriendsInteractiveMessage = (...args) => deferred(interactiveCreations, args);
  const interactiveOpen = opens.length;
  await enterFriends([], { ...queuePage, peerId, outgoingHistory:true,
    deliveryToken:'interactive-delivery', updateCursor:'interactive-first', canInteract:true, canCreateInteractive:true,
    items:[closedPoll, hiddenPoll, cutoff, fork, checklist, budget, editable, fileItem, regular] });
  await until(() => displayCard(hiddenPoll) && displayCard(checklist) && displayCard(budget),
    'Resuming the conversation did not restore its protected interactive rows');
  check(opens.length === interactiveOpen, 'Returning to an interactive conversation opened it a second time');
  const hiddenCard = displayCard(hiddenPoll);
  check(hiddenCard.querySelector('.poll-question').textContent === literalTitle &&
    hiddenCard.querySelector('.poll-answer-label').textContent === literalOption &&
    hiddenCard.querySelector('[aria-label="Ваш голос"]') && hiddenCard.textContent.includes('Часть событий ещё не получена.') &&
    !hiddenCard.querySelector('button, a, img, .poll-count, .poll-progress, .poll-footer'),
    'An open private poll changed literal text, revealed hidden results, or offered an unimplemented action');
  const closedCard = displayCard(closedPoll);
  check(closedCard.textContent.includes('Ваши голоса с разных устройств расходятся.') &&
    closedCard.textContent.includes('Участников с конфликтом голосов: 1') &&
    closedCard.querySelector('.poll-answer.winner .poll-count')?.textContent === '1 · 100%' &&
    closedCard.closest('li').querySelector('[aria-label="В очереди"]'), 'Closed poll lost its verified tally, conflict or row delivery status');
  check(displayCard(cutoff).querySelector('[role="status"]')?.textContent.includes('Не хватает событий для итога') &&
    !displayCard(cutoff).querySelector('.poll-count') && displayCard(fork).textContent.includes('противоречивые события') &&
    displayCard(budget).textContent.includes('лимит хранения'), 'Pending, conflicted and incomplete objects lost explicit status');
  const list = displayCard(checklist);
  const checks = [...list.querySelectorAll('input[type="checkbox"]')];
  check(checks.length === 2 && checks[0].checked && checks[0].disabled && checks[1].indeterminate && checks[1].disabled &&
    list.textContent.includes(checklistLabel) && list.textContent.includes('Названия пункта расходятся.') &&
    list.textContent.includes('Отметки пункта расходятся.') && !list.querySelector('a, img') &&
    messages().querySelector('.member-message-text strong')?.textContent === 'Ordinary Markdown still works' &&
    attachmentRow(fileItem)?.querySelector('.friends-attachment bdi').textContent === fileName,
    'Checklist states, literal labels, or existing text and attachment rendering changed');
  const updatedPoll = { ...hiddenPoll, interactive: { ...closedPoll.interactive, own: hiddenPoll.interactive.own } };
  const unknownCard = { ...cutoff, messageId:'9'.repeat(64), text:'Unloaded interactive row' };
  const visibleOrder = [...messages().querySelectorAll('li[id]')].map(row => row.id);
  (await request(interactiveReads, 0, [peerId, 'interactive-delivery', 'interactive-first'])).resolve({
    status:'ready', items:[], changedItems:[updatedPoll, unknownCard], updateCursor:'interactive-next', hasMore:false,
  });
  await until(() => displayCard(hiddenPoll)?.querySelector('.poll-count'), 'Live poll revision did not update the visible card');
  check(JSON.stringify([...messages().querySelectorAll('li[id]')].map(row => row.id)) === JSON.stringify(visibleOrder) &&
    !shown(unknownCard.text) && displayCard(closedPoll).closest('li').querySelector('[aria-label="В очереди"]'),
    'A poll revision inserted an unloaded row, reordered history, or changed a delivery status');
  const firstChoice = () => displayCard(editable)?.querySelector('button[aria-pressed]');
  (await until(firstChoice, 'Live poll without missing events omitted voting controls')).click();
  (await request(interactiveActions, 0, [{ peerId, token:'interactive-delivery', messageId:editable.messageId,
    direction:'incoming', action:{ kind:'vote', choiceId:'opaque-choice-a' } }])).resolve({ status:'queued' });
  check(firstChoice()?.getAttribute('aria-pressed') === 'false', 'Queuing an action changed the unconfirmed vote');
  for (const changed of directoryListeners) changed();
  const voted = { ...editable, interactive:{ ...editable.interactive, own:{ status:'choice', choiceId:'opaque-choice-a' } } };
  (await request(interactiveReads, 1, [peerId, 'interactive-delivery', 'interactive-next'])).resolve({ status:'ready', items:[],
    changedItems:[voted], updateCursor:'interactive-voted', hasMore:false });
  await until(() => firstChoice()?.getAttribute('aria-pressed') === 'true', 'Committed vote did not update the exact visible card');
  await click('Создать опрос');
  const createPoll = await until(() => document.querySelector('dialog[open]'), 'Poll creation did not open from the composer');
  const fillPoll = (field, value) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, value);
    field.dispatchEvent(new Event('input', { bubbles:true }));
  };
  fillPoll(createPoll.querySelector('input[required]'), 'Saturday plans');
  fillPoll(createPoll.querySelector('[aria-label="Ответ 1"]'), 'Walk');
  fillPoll(createPoll.querySelector('[aria-label="Ответ 2"]'), 'Stay in');
  await until(() => !createPoll.querySelector('button[type="submit"]').disabled, 'Valid Friends poll could not be published');
  createPoll.querySelector('button[type="submit"]').click();
  const firstCreation = await until(() => interactiveCreations[0], 'Poll creation did not reach the protected action');
  const operationId = firstCreation.args[0].operationId;
  check(/^[a-f0-9]{32}$/.test(operationId), 'Poll creation has no stable operation ID');
  const expectedCreation = { peerId, token:'interactive-delivery', operationId,
    creation:{ kind:'poll', title:'Saturday plans', options:['Walk','Stay in'], showInterim:true } };
  (await request(interactiveCreations, 0, [expectedCreation])).resolve({ status:'unavailable' });
  await until(() => createPoll.querySelector('[role="alert"]') && !createPoll.querySelector('button[type="submit"]').disabled,
    'Failed poll creation did not leave the form ready to retry');
  createPoll.querySelector('button[type="submit"]').click();
  (await request(interactiveCreations, 1, [expectedCreation])).resolve({ status:'queued' });
  await until(() => !createPoll.isConnected, 'Queued poll did not dismiss the creation dialog');
  check(!shown('Saturday plans') && profile()?.querySelector('textarea')?.value === composerDraft,
    'Poll creation invented an unconfirmed row or altered the message draft');
  for (const clear of listeners) clear();
  await until(() => !profile()?.querySelector('.friends-interactive-card'), 'Lock left protected interactive content visible');

  check(JSON.stringify(Object.entries(localStorage)) === persisted, 'Private data was persisted by the renderer');
  window.setTimeout = originalTimeout;
  root.unmount();
  check(directoryListeners.size === 0, 'Directory change listener leaked after unmount');
  await runNavigationBadges();
}

async function runNavigationBadges() {
  const { ServerApp } = await import('/src/ServerApp.tsx');
  localStorage.setItem('pawtalk.onboarding', 'complete');
  localStorage.setItem('pawtalk.nickname', 'Fixture');
  const badgeReads = [];
  const badgeListeners = new Set();
  const systemAccessReads = [];
  const systemAccessListeners = new Set();
  const cardChecks = [];
  const relayChoices = [];
  const relayRevocations = [];
  const relayApplies = [];
  const enrollmentPreviews = [];
  const enrollmentApplies = [];
  const settingsNodesReads = [];
  const sidebarOpens = [];
  const sidebarDrafts = new Map();
  const sidebarRtlAlias = 'صديق من جهة أخرى '.repeat(8);
  const windowActiveListeners = new Set();
  const noSubscription = () => () => {};
  const community = { serverId:'fixture-community', address:'https://fixture.invalid',
    name:'Fixture Community', status:'online' };
  const communityChannel = { id:'fixture-channel', name:'Fixture text', kind:'text', protected:false,
    position:0, revision:1, messageRevision:1, lastMessageId:7 };
  const communityState = { ...community, eventsLive:true, revision:1, controlRevision:1,
    self:{ effectiveProfileId:profileId, profileId, deviceId:'fixture-device', role:'member', permissions:[] },
    channels:[communityChannel], profiles:[], bindings:[], members:[], devices:[], voice:[] };
  let focused = true;
  let pawUnlockCalls = 0;
  let pawUnlockResult = 'unavailable';
  let pawRepairCalls = 0;
  let pawRepairResult = 'unavailable';
  let signInSettingsCalls = 0;
  const subscribe = (callbacks, callback) => {
    callbacks.add(callback);
    return () => { callbacks.delete(callback); };
  };
  window.desktop = {
    ...window.desktop,
    listFriendsContacts: async () => ({ status:'ready', rows:[
      { peerId, alias:'Sidebar first', unread:3, preview:{ text:'First protected preview', atMs:Date.now() } },
      { peerId:secondPeer, alias:sidebarRtlAlias, preview:{ text:'Second protected preview', atMs:Date.now() } },
    ], nextCursor:null }),
    listFriendsRequests: async () => ({ status:'ready', rows:[], nextCursor:null }),
    listFriendsRelaySelections: (...args) => deferred(settingsNodesReads, args),
    inspectFriendsContactCard: (...args) => deferred(cardChecks, args),
    previewFriendsRelayChoices: (...args) => deferred(relayChoices, args),
    previewFriendsRelayRevocation: (...args) => deferred(relayRevocations, args),
    applyFriendsRelayChoice: (...args) => deferred(relayApplies, args),
    friendsRelayEnrollmentPreview: (...args) => deferred(enrollmentPreviews, args),
    friendsRelayEnrollmentApply: (...args) => deferred(enrollmentApplies, args),
    resumeFriendsConversation: async () => ({ status:'none' }),
    openFriendsConversation: (...args) => deferred(sidebarOpens, args),
    saveFriendsDraft: async (target, text) => { sidebarDrafts.set(target, text); return { status:'saved' }; },
    capabilities: async () => ({ native:false }),
    configureKeys: async () => ({ failed:[] }),
    onInvitation: noSubscription,
    pendingInvitation: async () => '',
    onPtt: noSubscription,
    onAction: noSubscription,
    onSuspend: noSubscription,
    windowActive: async () => focused,
    onWindowActive: callback => subscribe(windowActiveListeners, callback),
    membership: async action => ({ value: ({
      activity:{ away:false }, 'link.pending':[], servers:[community], connect:communityState,
      messages:{ messages:[], first:1, last:7, unread:7, hasOlder:false, hasNewer:false },
    })[action] }),
    getFriendsBadges: (...args) => deferred(badgeReads, args),
    onFriendsBadgesChanged: callback => subscribe(badgeListeners, callback),
    getFriendsSystemAccess: (...args) => deferred(systemAccessReads, args),
    unlockPaw: async () => { pawUnlockCalls++; if (pawUnlockResult === 'verified') publishSystemAccess('available'); return pawUnlockResult; },
    repairPawLock: async () => { pawRepairCalls++; if (pawRepairResult === 'repaired') publishSystemAccess('paw-locked'); return pawRepairResult; },
    openPawWindowsSignInSettings: async () => { signInSettingsCalls++; return true; },
    onFriendsSystemAccessChanged: callback => subscribe(systemAccessListeners, callback),
  };
  const savedHasFocus = document.hasFocus;
  document.hasFocus = () => focused;
  const activate = value => {
    focused = value;
    for (const callback of windowActiveListeners) callback(value);
    window.dispatchEvent(new Event(value ? 'focus' : 'blur'));
  };
  const publish = counts => { for (const callback of badgeListeners) callback(counts); };
  const publishSystemAccess = state => { for (const callback of systemAccessListeners) callback(state); };
  const paw = () => document.querySelector('.member-home');
  const requestsTab = () => document.querySelector('.friends-nav-requests');
  const addContactTab = () => document.querySelector('.friends-nav-add-contact');
  const accessGate = () => document.querySelector('.friends-access-gate');
  const accessButton = label => [...(accessGate()?.querySelectorAll('button') ?? [])]
    .find(element => element.textContent.trim() === label);
  const returnToServer = () => accessButton('Вернуться на сервер');
  const retryAccess = () => accessButton('Проверить доступ ещё раз');
  const badge = anchor => anchor()?.querySelector('.friends-navigation-badge');
  const communityBadge = () => document.querySelector('.member-server-list .member-unread-badge')?.textContent;
  const noBadges = () => !badge(paw) && !badge(requestsTab);
  const rail = createRoot(document.getElementById('root'));
  try {
    rail.render(createElement(ServerApp));
    const initialAccess = await request(systemAccessReads, 0, []);
    check(!requestsTab() && !addContactTab() && noBadges(), 'Paw displayed private navigation before checking the Windows session');
    publishSystemAccess('available');
    const initial = await request(badgeReads, 0, []);
    await until(() => paw() && requestsTab() && communityBadge() === '7', 'Paw/Requests or independent Community badge missing');
    initialAccess.resolve('locked');
    await delay(50);
    check(requestsTab(), 'Stale Windows access check suppressed a newer authorized session');
    check(badgeListeners.size === 1 && noBadges(), 'Badge listeners duplicated or private counts appeared before first read');
    check(paw().getAttribute('aria-label') === 'Личное пространство' && requestsTab().textContent.trim() === 'Запросы',
      'Navigation labels changed with badge wiring');

    publish({ unreadMessages:5, incomingRequests:2 });
    await until(() => badge(paw)?.textContent === '7' && badge(requestsTab)?.textContent === '2',
      'Paw did not sum unread messages and incoming requests, or Requests included unread messages');
    initial.resolve({ unreadMessages:77, incomingRequests:3 });
    await delay(60);
    check(badge(paw)?.textContent === '7' && badge(requestsTab)?.textContent === '2', 'Older cached read replaced a newer pushed summary');
    function description(anchor) {
      const id = anchor()?.getAttribute('aria-describedby');
      return id ? document.getElementById(id)?.getAttribute('aria-label') : undefined;
    }
    check(description(paw) === 'Непрочитанные сообщения и входящие запросы: 7' &&
      description(requestsTab) === 'Входящих запросов: 2', 'Navigation badge description is missing or wrong');
    publish({ unreadMessages:98, incomingRequests:2 });
    await until(() => badge(paw)?.textContent === '99+' && badge(requestsTab)?.textContent === '2',
      'Paw did not cap the combined count');
    publish({ unreadMessages:0, incomingRequests:100 });
    await until(() => badge(requestsTab)?.textContent === '99+', 'Requests did not cap incoming count');
    publish({ unreadMessages:9, incomingRequests:0 });
    await until(() => badge(paw)?.textContent === '9' && !badge(requestsTab), 'Requests showed a zero badge or message count');
    publish({ unreadMessages:0, incomingRequests:0 });
    await until(noBadges, 'Zero summary left a visible badge');
    check(communityBadge() === '7', 'Friends summary changed the Community unread badge');
    const beforePrivateUpdates = JSON.stringify(Object.entries(localStorage));

    publish({ unreadMessages:4, incomingRequests:3 });
    await until(() => badge(paw)?.textContent === '7', 'Fixture could not display a pre-blur badge');
    activate(false);
    await until(noBadges, 'Blur retained private navigation badges');
    publish({ unreadMessages:47, incomingRequests:2 });
    await delay(60);
    check(noBadges(), 'A background badge event restored private counts');

    const staleIndex = badgeReads.length;
    activate(true);
    const stale = await request(badgeReads, staleIndex, []);
    activate(false);
    const freshIndex = badgeReads.length;
    activate(true);
    const fresh = await request(badgeReads, freshIndex, []);
    stale.resolve({ unreadMessages:71, incomingRequests:12 });
    await delay(60);
    check(noBadges(), 'Cached IPC from a prior focus interval restored private badges');
    publish(null);
    fresh.resolve({ unreadMessages:41, incomingRequests:6 });
    await delay(60);
    check(noBadges(), 'Cached IPC restored badge counts after the lock clear event');
    publish({ unreadMessages:3, incomingRequests:1 });
    await until(() => badge(paw)?.textContent === '4' && badge(requestsTab)?.textContent === '1',
      'Fresh authorized summary did not restore navigation badges');
    for (const clear of listeners) clear();
    await until(noBadges, 'History clear left a visible navigation badge');
    check(communityBadge() === '7' && JSON.stringify(Object.entries(localStorage)) === beforePrivateUpdates,
      'Badge privacy transitions changed Community unread state or wrote a renderer cache');

    requestsTab().click();
    await until(() => requestsTab()?.getAttribute('aria-current') === 'page', 'Could not select Requests before Windows locked');
    publishSystemAccess('locked');
    await until(() => !requestsTab() && noBadges() && document.body.textContent.includes('Личное пространство заблокировано'),
      'Windows lock did not replace private navigation and content');
    check(!returnToServer() && !retryAccess(), 'Paw offered a previous Community or an app unlock action without one');
    publish({ unreadMessages:87, incomingRequests:5 });
    await delay(60);
    check(noBadges() && communityBadge() === '7', 'A late Friends count leaked or changed the Community badge');
    const communityButton = document.querySelector('.member-server-list button');
    communityButton.click();
    await until(() => communityButton.getAttribute('aria-current') === 'page' &&
      document.getElementById('server-channels')?.textContent.includes('Fixture text'), 'Windows lock blocked Community navigation');
    publishSystemAccess('available');
    await delay(60);
    check(communityButton.getAttribute('aria-current') === 'page', 'Restored Windows access interrupted Community');

    publishSystemAccess('paw-locked');
    paw().click();
    await until(() => accessButton('Разблокировать Paw') && noBadges(),
      'Paw Lock did not hide private navigation and show its explicit Windows verification action');
    check(pawUnlockCalls === 0 && !retryAccess(), 'Paw Lock auto-unlocked or offered a system-status retry');
    accessButton('Разблокировать Paw').click();
    await until(() => pawUnlockCalls === 1 && accessButton('Открыть параметры входа Windows'),
      'Unavailable Hello did not keep Paw closed with a recovery action');
    check(!requestsTab(), 'Unavailable Hello opened private navigation');
    accessButton('Открыть параметры входа Windows').click();
    await until(() => signInSettingsCalls === 1, 'Windows sign-in recovery action was not forwarded');
    pawUnlockResult = 'verified';
    accessButton('Разблокировать Paw').click();
    await until(() => pawUnlockCalls === 2 && requestsTab(), 'Paw did not resume after explicit Hello verification');
    publishSystemAccess('paw-recovery');
    await until(() => accessButton('Восстановить блокировку Paw') && noBadges() && !requestsTab(),
      'Damaged Paw Lock policy did not close personal content and offer verified repair');
    accessButton('Восстановить блокировку Paw').click();
    await until(() => pawRepairCalls === 1 && accessButton('Открыть параметры входа Windows'),
      'Unavailable repair verification did not leave Paw closed');
    pawRepairResult = 'repaired';
    accessButton('Восстановить блокировку Paw').click();
    await until(() => pawRepairCalls === 2 && accessButton('Разблокировать Paw'),
      'Verified repair did not restore the restrictive locked state');
    check(!requestsTab(), 'Repair bypassed the separate Paw unlock');
    accessButton('Разблокировать Paw').click();
    await until(() => pawUnlockCalls === 3 && requestsTab(), 'Repaired Paw did not unlock after a new verification');
    communityButton.click();
    await until(() => communityButton.getAttribute('aria-current') === 'page', 'Paw unlock interrupted Community navigation');

    const settingsDialog = () => document.querySelector('dialog.settings-modal[open]');
    const nodesDialog = () => document.querySelector('dialog[open][aria-label="Узлы"]');
    const nodesButton = () => [...(settingsDialog()?.querySelectorAll('#settings-anchor-general button') ?? [])]
      .find(button => button.textContent.trim() === 'Открыть узлы');
    const openGeneral = async () => {
      document.querySelector('.member-rail-settings').click();
      (await until(() => settingsDialog()?.querySelector('#settings-tab-general'), 'System settings are missing')).click();
      return until(nodesButton, 'Settings did not expose the authorized Relay entry');
    };
    const selectedCommunity = () => communityButton.getAttribute('aria-current') === 'page' &&
      document.getElementById('server-channels')?.textContent.includes('Fixture text');
    const communityComposer = () => document.querySelector('.room-chat .member-composer textarea');
    const draftComposer = await until(communityComposer, 'Community composer was unavailable before opening Settings');
    const setComposerText = value => {
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(draftComposer, value);
      draftComposer.dispatchEvent(new Event('input', { bubbles:true }));
    };
    setComposerText('Draft before opening Relay settings');
    const relayEntry = await openGeneral();
    const outerSettings = settingsDialog();
    check(!nodesDialog() && settingsNodesReads.length === 0, 'Opening Settings implicitly loaded protected Relay routes');
    relayEntry.click();
    await until(nodesDialog, 'Settings Relay entry did not open the child dialog');
    const settingsRoute = { origin:'https://settings-relay.example', relayId:'1'.repeat(64),
      generationId:'2'.repeat(64), tlsFingerprint:'3'.repeat(64) };
    const relayRows = { status:'ready', items:[{ peerProfileId:peerId, alias:'Settings Relay contact', route:settingsRoute }],
      nextCursor:null };
    (await request(settingsNodesReads, 0, [null])).resolve(relayRows);
    await until(() => nodesDialog()?.textContent.includes('Settings Relay contact'), 'Settings did not show authorized Relay data');
    check(nodesDialog().textContent.includes('Проверка недоступна'), 'Nodes claimed availability without an installed probe bridge');
    outerSettings.querySelector('#settings-tab-general').focus();
    check(nodesDialog().contains(document.activeElement), 'The outer Settings dialog could take focus while Relay was open');
    [...nodesDialog().querySelectorAll('button')].find(button => button.textContent.trim() === 'Назад').click();
    await until(() => !nodesDialog() && document.activeElement === relayEntry, 'Relay Back did not restore focus to its Settings entry');
    check(settingsDialog() === outerSettings && selectedCommunity(), 'Relay Back changed settings or the selected Community');
    relayEntry.click();
    (await until(nodesDialog, 'Settings Relay did not reopen')).dispatchEvent(new Event('cancel', { bubbles:true, cancelable:true }));
    await until(() => !nodesDialog() && document.activeElement === relayEntry, 'Relay Escape dismissed outer Settings or lost focus');

    const delayedReadIndex = settingsNodesReads.length;
    relayEntry.click();
    const delayedSettingsNodes = await request(settingsNodesReads, delayedReadIndex, [null]);
    publishSystemAccess('locked');
    await until(() => !nodesDialog() && !nodesButton(), 'Windows lock left the Settings Relay dialog or entry exposed');
    delayedSettingsNodes.resolve(relayRows);
    await delay(60);
    check(settingsDialog() === outerSettings && selectedCommunity() && !document.body.textContent.includes('Settings Relay contact'),
      'Lock changed Settings or Community, or a delayed Relay response exposed private data');
    publishSystemAccess('available');
    const readsBeforeUnlock = settingsNodesReads.length;
    await until(nodesButton, 'Settings Relay entry did not return after Windows unlock');
    check(!nodesDialog() && settingsNodesReads.length === readsBeforeUnlock, 'Unlock reopened private Relay data without a user action');
    outerSettings.querySelector('.modal-heading > button').click();
    await until(() => !settingsDialog() && selectedCommunity(), 'Closing Settings changed the selected Community');
    check(communityComposer() === draftComposer && draftComposer.value === 'Draft before opening Relay settings',
      'Relay settings discarded the draft or remounted the Community composer');
    setComposerText('');

    paw().click();
    await until(() => requestsTab()?.getAttribute('aria-current') === 'page' && noBadges(),
      'Returning to Paw did not restore Requests or displayed a stale private count');
    const friendsTab = () => document.querySelector('.friends-nav-friends');
    friendsTab().click();
    const sidebarRows = () => [...document.querySelectorAll('.friends-rail-dialogs .friends-directory-conversation')];
    await until(() => sidebarRows().length === 2, 'The Paw rail did not load the protected conversation list');
    check(!profile()?.querySelector('.friends-directory') &&
      profile()?.textContent.includes('Выберите диалог в боковой панели.') &&
      document.querySelector('.friends-rail-dialogs')?.textContent.includes('First protected preview') &&
      sidebarRows()[0].querySelector('.friends-directory-unread')?.textContent === '3',
    'The conversation list duplicated in the main view or lost its preview and unread count');
    const friendsSidebar = document.getElementById('server-channels');
    const savedSidebarWidth = friendsSidebar.style.width;
    friendsSidebar.style.width = '220px';
    window.sidebarGeometry = [];
    for (const palette of [defaultTheme, themePresets[5]]) {
      applyTheme({ ...palette, fontSize:18 });
      const scroller = friendsSidebar.querySelector('.member-channel-scroll');
      const sidebarBox = friendsSidebar.getBoundingClientRect();
      check(scroller.scrollWidth <= scroller.clientWidth + 1, 'The narrow Friends sidebar overflows horizontally');
      for (const row of sidebarRows()) {
        row.scrollIntoView({ block:'nearest' });
        const box = row.getBoundingClientRect();
        check(box.width > 0 && box.left >= sidebarBox.left - 1 && box.right <= sidebarBox.right + 1 &&
          box.height > 0 && box.top >= scroller.getBoundingClientRect().top - 1 &&
          box.bottom <= scroller.getBoundingClientRect().bottom + 1,
        'A protected conversation row is clipped in the narrow sidebar');
      }
      window.sidebarGeometry.push({ theme:palette === defaultTheme ? 'dark' : 'light',
        sidebarWidth:Math.round(sidebarBox.width), scrollWidth:scroller.scrollWidth,
        clientWidth:scroller.clientWidth, rowWidths:sidebarRows().map(row => Math.round(row.getBoundingClientRect().width)),
        background:getComputedStyle(friendsSidebar).backgroundColor });
    }
    check(window.sidebarGeometry[0].background !== window.sidebarGeometry[1].background,
      'The Friends sidebar ignored the selected theme');
    friendsSidebar.style.width = savedSidebarWidth;
    applyTheme(defaultTheme);
    sidebarRows()[0].focus();
    sidebarRows()[0].dispatchEvent(new KeyboardEvent('keydown', { key:'ArrowDown', bubbles:true }));
    check(document.activeElement === sidebarRows()[1], 'The sidebar list lost ArrowDown navigation');
    sidebarRows()[1].dispatchEvent(new KeyboardEvent('keydown', { key:'Home', bubbles:true }));
    check(document.activeElement === sidebarRows()[0], 'The sidebar list lost Home navigation');
    sidebarRows()[0].click();
    (await request(sidebarOpens, 0, [peerId, null])).resolve({ ...history('s', 'First sidebar conversation'), peerId,
      draftToken:'sidebar-first-draft' });
    await until(() => profile()?.textContent.includes('First sidebar conversation') &&
      sidebarRows()[0]?.getAttribute('aria-current') === 'page', 'Opening a sidebar row did not select its conversation');
    check(profile().querySelector('.friends-conversation-heading bdi')?.textContent === shortId(peerId),
      'The first unnamed conversation had an ambiguous heading');
    check(sidebarRows().length === 2 && !profile().querySelector('.friends-directory'),
      'Opening a conversation removed or duplicated the sidebar list');
    const sidebarComposer = () => profile()?.querySelector('.friends-draft-editor textarea');
    const typeSidebarDraft = value => {
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(sidebarComposer(), value);
      sidebarComposer().dispatchEvent(new Event('input', { bubbles:true }));
    };
    await until(sidebarComposer, 'The first sidebar conversation has no draft editor');
    typeSidebarDraft('First saved sidebar draft');
    await until(() => sidebarDrafts.get(peerId) === 'First saved sidebar draft', 'The first sidebar draft was not saved');
    sidebarRows()[1].click();
    (await request(sidebarOpens, 1, [secondPeer, null])).resolve({ ...history('t', 'Second sidebar conversation'), peerId:secondPeer,
      draftToken:'sidebar-second-draft', alias:sidebarRtlAlias });
    await until(() => profile()?.textContent.includes('Second sidebar conversation') &&
      sidebarRows()[1]?.getAttribute('aria-current') === 'page', 'Switching sidebar conversations failed');
    const rtlHeading = profile().querySelector('.friends-conversation-heading');
    const rtlName = rtlHeading?.querySelector('bdi');
    check(rtlName?.textContent === sidebarRtlAlias && rtlName.getAttribute('dir') === 'auto' &&
      document.getElementById(rtlHeading.getAttribute('aria-describedby'))?.textContent === secondPeer &&
      rtlHeading.getBoundingClientRect().right <= profile().getBoundingClientRect().right + 1,
    'A long RTL alias lost the exact peer ID or overflowed the conversation heading');
    const savedProfileWidth = profile().style.width;
    profile().style.width = '320px';
    window.conversationHeadingGeometry = [];
    for (const palette of [defaultTheme, themePresets[5]]) {
      applyTheme({ ...palette, fontSize:18 });
      const headingBox = rtlHeading.getBoundingClientRect();
      const nameBox = rtlName.getBoundingClientRect();
      const profileBox = profile().getBoundingClientRect();
      check(headingBox.width > 0 && headingBox.right <= profileBox.right - 20 &&
        nameBox.left >= headingBox.left && nameBox.right <= headingBox.right + 1 &&
        rtlName.scrollWidth > rtlName.clientWidth && getComputedStyle(rtlName).textOverflow === 'ellipsis',
      'A long RTL conversation name escaped the narrow heading or lost truncation');
      window.conversationHeadingGeometry.push({ theme:palette === defaultTheme ? 'dark' : 'light',
        profileWidth:Math.round(profileBox.width), headingWidth:Math.round(headingBox.width),
        nameWidth:Math.round(nameBox.width), background:getComputedStyle(profile()).backgroundColor });
    }
    check(window.conversationHeadingGeometry[0].background !== window.conversationHeadingGeometry[1].background,
      'The conversation header ignored the selected theme');
    profile().style.width = savedProfileWidth;
    applyTheme(defaultTheme);
    await until(sidebarComposer, 'The second sidebar conversation has no draft editor');
    typeSidebarDraft('Second saved sidebar draft');
    await until(() => sidebarDrafts.get(secondPeer) === 'Second saved sidebar draft', 'The second sidebar draft was not saved');
    sidebarRows()[0].click();
    (await request(sidebarOpens, 2, [peerId, null])).resolve({ ...history('s', 'First sidebar conversation'), peerId,
      draft:'First saved sidebar draft', draftToken:'sidebar-first-draft' });
    await until(() => sidebarComposer()?.value === 'First saved sidebar draft' &&
      sidebarRows()[0]?.getAttribute('aria-current') === 'page', 'Switching back did not restore the first saved draft');
    communityButton.click();
    await until(() => selectedCommunity() && !document.querySelector('.friends-rail-dialogs') &&
      !document.body.textContent.includes('First protected preview') &&
      !document.body.textContent.includes(sidebarRtlAlias),
    'Leaving Paw for Community retained a private sidebar preview');
    paw().click();
    await until(() => sidebarRows().length === 2 && friendsTab()?.getAttribute('aria-current') === 'page',
      'Returning to Paw did not restore the protected conversation list');
    publishSystemAccess('locked');
    await until(() => !document.querySelector('.friends-rail-dialogs') &&
      !document.body.textContent.includes('Second protected preview') &&
      !document.body.textContent.includes(sidebarRtlAlias),
      'Windows lock left protected sidebar previews visible');
    publishSystemAccess('available');
    await until(() => sidebarRows().length === 2 && friendsTab()?.getAttribute('aria-current') === 'page',
      'Unlock did not restore the protected Friends page');
    requestsTab().click();
    await until(() => requestsTab()?.getAttribute('aria-current') === 'page' && !document.querySelector('.friends-rail-dialogs'),
      'Leaving Friends retained its protected sidebar list');
    (await openGeneral()).click();
    (await until(nodesDialog, 'Settings Relay did not open from Paw')).querySelector('.modal-heading > button').click();
    await until(() => !nodesDialog() && settingsDialog(), 'Relay Close did not return to Settings in Paw');
    settingsDialog().querySelector('.modal-heading > button').click();
    await until(() => !settingsDialog() && requestsTab()?.getAttribute('aria-current') === 'page',
      'Closing Relay Settings did not preserve the selected Requests page');
    publishSystemAccess('locked');
    await until(() => !requestsTab(), 'Paw stayed open after a second Windows lock');
    (await until(returnToServer, 'Paw did not offer to return to the previously selected Community')).click();
    await until(() => communityButton.getAttribute('aria-current') === 'page' &&
      document.getElementById('server-channels')?.textContent.includes('Fixture text'), 'Return from locked Paw did not reopen Community');
    await until(() => document.activeElement?.matches('.room-chat .member-composer textarea'),
      'Return from locked Paw did not preserve the ordinary Community composer focus');
    paw().click();
    await until(returnToServer, 'Returning to Community changed the private access state');
    publishSystemAccess('available');
    await until(() => requestsTab()?.getAttribute('aria-current') === 'page' && document.activeElement?.id === 'home-friends-title',
      'Restoring Windows access in Paw did not return keyboard focus to the selected page');

    publishSystemAccess('unavailable');
    const firstRetryIndex = systemAccessReads.length;
    (await until(retryAccess, 'Unavailable Paw did not offer to check access again')).click();
    const staleRetry = await request(systemAccessReads, firstRetryIndex, []);
    await until(() => accessGate()?.textContent.includes('Проверяем доступ к личному пространству…'),
      'The access retry did not display its actual checking state');
    check(returnToServer() && !requestsTab(), 'Pending access check hid the Community escape or exposed private content');
    publishSystemAccess('locked');
    staleRetry.resolve('available');
    await delay(70);
    check(accessGate()?.textContent.includes('Личное пространство заблокировано') && !requestsTab(),
      'A retry response older than the Windows lock restored private access');
    publishSystemAccess('unavailable');
    (await until(retryAccess, 'Paw did not allow retry after a new unavailable state')).click();
    (await request(systemAccessReads, firstRetryIndex + 1, [])).resolve('available');
    await until(() => requestsTab()?.getAttribute('aria-current') === 'page' && document.activeElement?.id === 'home-friends-title',
      'A current access retry did not restore the previous Paw page and its focus');

    addContactTab().click();
    const cardField = await until(() => profile()?.querySelector('.friends-contact-card-verification textarea'),
      'The Paw rail did not open contact-card verification');
    check(addContactTab().getAttribute('aria-current') === 'page' &&
      document.activeElement?.textContent === 'Добавить контакт', 'Add contact navigation did not focus the page heading');
    function enterCard(card) {
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(cardField, card);
      cardField.dispatchEvent(new Event('input', { bubbles:true }));
    }
    enterCard('fixture signed contact card');
    await click('Проверить');
    const lateCard = await request(cardChecks, 0, ['fixture signed contact card']);
    for (const clear of listeners) clear();
    lateCard.resolve({ status:'verified-card', profileId:secondPeer });
    await until(() => cardField.value === '' && !shown(shortId(secondPeer)) && !shown(secondPeer), 'Privacy clear left a visible card or its draft');
    await delay(25);
    check(!shown('Подпись карточки действительна') && !profile()?.querySelector('input[readonly]'),
      'A revoked check showed a late verified result');
    check(relayChoices.length === 0 && relayApplies.length === 0, 'Revoked card inspected or applied a Relay');
    enterCard('fixture retry contact card');
    await click('Проверить');
    (await request(cardChecks, 1, ['fixture retry contact card'])).resolve({ status:'invalid-card' });
    await until(() => shown('Карточка контакта недействительна.'), 'Contact-card verification did not show a rejection');
    enterCard('fixture valid contact card');
    await click('Проверить');
    (await request(cardChecks, 2, ['fixture valid contact card'])).resolve({ status:'verified-card', profileId:secondPeer });
    await until(() => profile()?.querySelector('input[readonly]')?.value === secondPeer && cardField.value === '',
      'Verified card did not display the authenticated ID and clear the input');
    check(shown('Для отправки запроса в друзья нужен отдельный код приглашения.'),
      'Authenticated contact card did not explain the independent request code');
    const route = { origin:'https://relay.pawtalk.net', relayId:'1'.repeat(64), generationId:'2'.repeat(64), tlsFingerprint:'3'.repeat(64) };
    (await request(relayChoices, 0, ['fixture valid contact card'])).resolve({ status:'ready', peerProfileId:secondPeer,
      choices:[{ token:'4'.repeat(32), route }] });
    await until(() => shown(route.origin) && button('Выбрать Relay'), 'Verified route choice did not show the proposed host');
    const candidateInputs = [...profile().querySelector('fieldset').querySelectorAll('input')].map(input => input.value);
    check(candidateInputs.join(' ') === [route.relayId, route.generationId, route.tlsFingerprint].join(' '),
      'The proposed Relay details are incomplete');
    check(relayApplies.length === 0, 'Verified card selected a route without an explicit action');
    check(enrollmentPreviews.length === 0 && enrollmentApplies.length === 0 && !button('Запросить допуск к Relay'),
      'A proposed Relay offered enrollment before the route was selected');
    await click('Выбрать Relay');
    (await request(relayApplies, 0, ['4'.repeat(32)])).resolve({ status:'selected' });
    await until(() => shown('Выбор Relay сохранён.'), 'Verified route choice did not show the result');
    const enrollment = await request(enrollmentPreviews, 0, [secondPeer]);
    check(enrollmentApplies.length === 0 && !button('Запросить допуск к Relay'), 'The user had not approved an enrollment attempt');
    enrollment.resolve({ status:'ready', token:'6'.repeat(32), route });
    await until(() => button('Запросить допуск к Relay') && shown(route.origin), 'The chosen route did not offer its enrollment action');
    await click('Запросить допуск к Relay');
    const attemptedEnrollment = await request(enrollmentApplies, 0, ['6'.repeat(32)]);
    await until(() => shown('Запрашиваем допуск к Relay…') && !button('Запросить допуск к Relay'),
      'Pending enrollment left the action enabled');
    attemptedEnrollment.resolve({ status:'roster-pending', grantId:'fixture-private-grant', credential:'fixture-private-token' });
    await until(() => shown('Допуск к Relay получен. Актуальность реестра устройств пока не подтверждена.'), 'A pending roster looked fully confirmed');
    check(!shown('fixture-private-grant') && !shown('fixture-private-token') && !button('Запросить допуск к Relay'),
      'The renderer exposed internal enrollment data or retained the used token');
    [...profile().querySelectorAll('summary')].find(control => control.textContent === 'Управление выбранным Relay').click();
    await click('Показать выбранный Relay');
    (await request(relayRevocations, 0, [secondPeer])).resolve({ status:'ready', peerProfileId:secondPeer,
      choices:[{ token:'5'.repeat(32), route }] });
    (await request(enrollmentPreviews, 1, [secondPeer])).resolve({ status:'ready', token:'7'.repeat(32),
      route:{ ...route, tlsFingerprint:'8'.repeat(64) } });
    await until(() => button('Отозвать выбор Relay') && !button('Отозвать выбор Relay').disabled,
      'Loading enrollment prevented the already selected route from being managed');
    check(!button('Запросить допуск к Relay'), 'A substituted fingerprint exposed an enrollment action');
    await click('Отозвать выбор Relay');
    (await request(relayApplies, 1, ['5'.repeat(32)])).resolve({ status:'revoked' });
    await until(() => shown('Выбор Relay отозван.'), 'Route revocation did not show its result');
    publishSystemAccess('locked');
    await until(() => !addContactTab() && !cardField.isConnected && !shown(shortId(secondPeer)) && !shown(secondPeer), 'Windows lock retained the Add contact page');
    publishSystemAccess('available');
    await until(() => addContactTab()?.getAttribute('aria-current') === 'page' && document.activeElement?.id === 'home-friends-title',
      'Unlock did not restore Add contact navigation and focus');
    check(profile()?.querySelector('.friends-contact-card-verification textarea')?.value === '' &&
      !profile()?.querySelector('input[readonly]'), 'Unlock restored a private card or verification result');

    const shownCards = [];
    const copiedShownCards = [];
    window.desktop.showFriendsContactCard = (...args) => deferred(shownCards, args);
    window.desktop.copyShownFriendsContactCard = (...args) => deferred(copiedShownCards, args);
    document.querySelector('.friends-nav-profile').click();
    const verifyFromProfile = await until(() => button('Проверить карточку контакта'),
      'The existing profile no longer opens the contact-card verifier');
    verifyFromProfile.click();
    const verifierDialog = await until(() => profile()?.querySelector('dialog[open]'),
      'The existing contact-card modal did not open');
    check(document.activeElement === verifierDialog.querySelector('textarea'), 'The existing modal did not focus its input');
    verifierDialog.dispatchEvent(new Event('cancel', { cancelable:true }));
    await until(() => !profile()?.querySelector('dialog[open]') && document.activeElement === verifyFromProfile,
      'Closing the existing modal did not return focus to the profile trigger');

    const myCard = await until(() => button('Моя карточка профиля'), 'Profile did not offer its real contact card');
    myCard.click();
    const ownDialog = () => profile()?.querySelector('dialog.friends-own-card[open]');
    const signedText = 'pawtalk-friends:v1:fixture-visible-signed-own-card';
    const response = { text:signedText, expiresAtMs:Date.now() + 60_000 };
    (await request(shownCards, 0, [profileId])).resolve(response);
    await until(() => ownDialog()?.querySelector('textarea[readonly]')?.value === signedText,
      'Own-card viewer did not display the exact returned signed card');
    const ownCopy = () => [...(ownDialog()?.querySelectorAll('button') ?? [])]
      .find(control => control.textContent.trim() === 'Скопировать карточку');
    ownCopy().click();
    (await request(copiedShownCards, 0, [profileId, signedText])).resolve();
    await until(() => ownDialog()?.textContent.includes('Скопировано в буфер обмена.'), 'Copying the shown card was not confirmed');
    ownDialog().dispatchEvent(new Event('cancel', { cancelable:true }));
    await until(() => !ownDialog() && document.activeElement === myCard, 'Closing My card did not restore its trigger focus');
    myCard.click();
    (await request(shownCards, 1, [profileId])).resolve({ ...response, expiresAtMs:Date.now() - 1 });
    await until(() => ownDialog()?.textContent.includes('Срок действия карточки контакта истёк.'), 'An expired own card was still displayed');
    check(!ownDialog().querySelector('textarea') && !ownCopy(), 'The expired card was selectable or copyable');
    [...ownDialog().querySelectorAll('button')].find(control => control.textContent === 'Обновить карточку').click();
    const staleOwnCard = await request(shownCards, 2, [profileId]);
    for (const clear of listeners) clear();
    staleOwnCard.resolve(response);
    await until(() => !ownDialog(), 'A privacy clear left My card open');
    await delay(25);
    check(!profile()?.querySelector('textarea[value="' + signedText + '"]') && !ownDialog(),
      'A late own-card read reopened the dialog after privacy clearance');
  } finally {
    rail.unmount();
    document.hasFocus = savedHasFocus;
  }
  check(badgeListeners.size === 0 && systemAccessListeners.size === 0 && windowActiveListeners.size === 0 && listeners.size === 0,
    'Navigation badge, window, or privacy-clear listeners leaked after unmount');
}

function runInteractiveCardActions() {
  const host = document.body.appendChild(document.createElement('div'));
  const outside = document.body.appendChild(document.createElement('button'));
  const renderer = createRoot(host);
  const received = [];
  const onAction = action => received.push(action);
  const show = (snapshot, props) => flushSync(() => renderer.render(createElement(FriendsInteractiveCard,
    { title: 'Test', snapshot, ...props })));
  const buttons = () => [...host.querySelectorAll('button')];
  const named = (name, parent = host) => [...parent.querySelectorAll('button')].find(button => button.textContent.trim() === name);
  const press = button => flushSync(() => button.click());
  const dialog = () => host.querySelector('dialog[open]');
  const choices = () => buttons().filter(button => button.hasAttribute('aria-pressed'));
  const checkboxes = () => [...host.querySelectorAll('input[type=checkbox]')];
  const poll = { kind: 'poll', status: 'open', options: [{ id:'option-0', label:'A' }, { id:'option-1', label:'B' }],
    own: { status:'choice', choiceId:'option-0' } };
  const checklist = { kind:'checklist', status:'ready', items:[
    { id:'item-0', label:{ status:'value', text:'Regular' }, mark:'unchecked' },
    { id:'item-1', label:{ status:'value', text:'Conflicting' }, mark:'conflict' },
  ] };
  try {
    show(poll, {});
    check(buttons().length === 0, 'Without permission a poll must remain read-only');
    show(poll, { onAction });
    choices()[0].click();
    check(received.length === 0 && choices()[0].getAttribute('aria-pressed') === 'true', 'The confirmed choice needs no replay');
    choices()[1].click();
    check(choices()[1].getAttribute('aria-pressed') === 'false', 'A replacement must await authoritative confirmation');
    const withdraw = buttons().at(-1);
    withdraw.focus();
    withdraw.click();
    show(poll, { onAction, pending:true });
    check(document.activeElement === withdraw && withdraw.getAttribute('aria-disabled') === 'true', 'Withdrawal must retain pending focus');
    show({ ...poll, own: { status:'withdrawn' } }, { onAction });
    check(document.activeElement === choices()[0], 'Confirmed withdrawal must focus a surviving choice');
    show({ ...poll, own: { status:'conflict' } }, { onAction });
    check(choices().every(button => button.getAttribute('aria-pressed') === 'false'), 'A conflict is not a confirmed choice');
    choices()[0].click();
    show(poll, { onAction, pending:true });
    buttons().forEach(button => button.click());
    check(buttons().every(button => !button.disabled && button.getAttribute('aria-disabled') === 'true') &&
      host.querySelector('[aria-busy=true]'), 'Pending poll controls must be locked and remain focusable');
    show({ ...poll, partial:true }, { onAction });
    check(buttons().length === 0 && document.activeElement === host.querySelector('strong'),
      'Losing all focused controls must leave focus at the card title');
    outside.focus();
    show({ ...poll, status:'closed' }, { onAction });
    check(buttons().length === 0 && document.activeElement === outside, 'A closed poll must stay read-only and leave external focus alone');

    show(checklist, { onAction });
    checkboxes()[0].click();
    check(!checkboxes()[0].checked && checkboxes()[1].indeterminate && checkboxes()[1].disabled,
      'Checklist state must await confirmation and show conflict as mixed');
    show({ ...checklist, items: [ { ...checklist.items[0], mark:'checked' }, checklist.items[1] ] }, { onAction });
    checkboxes()[0].click();
    check(checkboxes()[0].checked, 'Unchecking must await confirmation');
    check(buttons().length === 2 && host.querySelector('[role=group][aria-labelledby]'), 'The conflict must offer both choices by item');
    buttons().forEach(button => button.click());
    const resolve = buttons().at(-1);
    resolve.focus();
    show(checklist, { onAction, pending:true });
    check([...buttons(), ...checkboxes()].every(control => control.disabled || control.getAttribute('aria-disabled') === 'true') &&
      document.activeElement === resolve, 'Pending checklist controls must be locked and retain focus');
    checkboxes()[0].focus();
    checkboxes()[0].click();
    check(document.activeElement === checkboxes()[0] && !checkboxes()[0].checked, 'A pending checkbox must retain focus and its confirmed value');
    resolve.focus();
    buttons().forEach(button => button.click());
    show({ ...checklist, items: [checklist.items[0], { ...checklist.items[1], mark:'unchecked' }] }, { onAction });
    check(document.activeElement === checkboxes()[1], 'Conflict resolution must keep keyboard focus on its item');
    const originalHasFocus = document.hasFocus;
    try {
      document.hasFocus = () => false;
      show({ ...checklist, status:'pending' }, { onAction });
      check(document.activeElement === document.body, 'Projection changes must not restore card focus when the window blurs');
    } finally {
      document.hasFocus = originalHasFocus;
    }
    show({ ...checklist, partial:true }, { onAction });
    check(buttons().length === 0 && checkboxes().every(input => input.disabled), 'A partial checklist must remain read-only');
    check(JSON.stringify(received) === JSON.stringify([
      { kind:'vote', choiceId:'option-1' }, { kind:'vote', choiceId:null }, { kind:'vote', choiceId:'option-0' },
      { kind:'mark', itemId:'item-0', checked:true }, { kind:'mark', itemId:'item-0', checked:false },
      { kind:'mark', itemId:'item-1', checked:true }, { kind:'mark', itemId:'item-1', checked:false },
    ]), 'Interactive cards sent unexpected action intents');

    received.length = 0;
    show(poll, { onAction });
    check(!named('Завершить опрос'), 'Ordinary participants cannot close a poll');
    const authorPoll = { ...poll, canClose:true };
    show(authorPoll, { onAction });
    press(named('Завершить опрос'));
    check(dialog() && received.length === 0, 'Closing a poll requires explicit confirmation');
    press(named('Отмена', dialog()));
    check(!dialog() && received.length === 0, 'Cancelling close must send no intent');
    press(named('Завершить опрос'));
    show({ ...authorPoll, partial:true }, { onAction });
    check(!dialog() && !named('Завершить опрос'), 'A partial poll must revoke an open confirmation');
    show(authorPoll, { onAction });
    press(named('Завершить опрос'));
    press(named('Завершить опрос', dialog()));
    check(host.textContent.includes('Опрос открыт'), 'Closing stays controlled by the snapshot');

    show(checklist, { onAction });
    check(!named('Добавить пункт') && !named('Переименовать пункт') && !named('Удалить пункт'), 'Only the checklist author may edit its structure');
    const editable = { ...checklist, canEdit:true };
    show(editable, { onAction });
    press(named('Добавить пункт'));
    flushSync(() => setInteractiveField(dialog().querySelector('input'), ' Added '));
    press(named('Сохранить', dialog()));
    check(!host.textContent.includes('Added'), 'Checklist addition must await confirmation');

    press(named('Переименовать пункт'));
    check(dialog().querySelector('input').value === 'Regular', 'Rename starts with the protected label');
    flushSync(() => setInteractiveField(dialog().querySelector('input'), ' Renamed '));
    press(named('Сохранить', dialog()));
    check(host.textContent.includes('Regular') && !host.textContent.includes('Renamed'), 'Checklist rename must await confirmation');

    press(named('Удалить пункт'));
    check(dialog().textContent.includes('Regular') && received.length === 3, 'Deleting the exact checklist item requires confirmation');
    show(editable, { onAction, pending:true });
    press(named('Удалить пункт', dialog()));
    check(received.length === 3, 'Pending confirmation cannot send a duplicate admin action');
    show(editable, { onAction });
    press(named('Удалить пункт', dialog()));
    check(host.textContent.includes('Regular') && JSON.stringify(received) === JSON.stringify([
      { kind:'close' }, { kind:'add', text:'Added' }, { kind:'rename', itemId:'item-0', text:'Renamed' }, { kind:'remove', itemId:'item-0' },
    ]), 'Only confirmed admin intents are sent and the existing row stays until the update');
  } finally {
    renderer.unmount();
    host.remove();
    outside.remove();
  }
}

function setInteractiveField(field, text) {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, text);
  field.dispatchEvent(new Event('input', { bubbles:true }));
}

async function runInteractiveCreationForms() {
  const host = document.body.appendChild(document.createElement('div'));
  const renderer = createRoot(host);
  const sent = [];
  let closed = 0;
  const show = (Dialog, props) => flushSync(() => renderer.render(createElement(Dialog, {
    onClose: () => closed++, onPosted: async () => {}, ...props,
  })));
  const dialog = () => host.querySelector('dialog[open]');
  const fill = values => flushSync(() => {
    const inputs = dialog().querySelectorAll('input:not([type=checkbox])');
    values.forEach((value, index) => setInteractiveField(inputs[index], value));
  });
  const submit = () => flushSync(() => dialog().querySelector('button[type=submit]').click());
  try {
    show(PollDialog, { serverId:'community', channelId:'channel' });
    check(dialog().querySelector('select') && dialog().querySelectorAll('input[type=checkbox]').length === 3,
      'Community polls keep deadline and settings');
    flushSync(() => renderer.render(null));
    show(PollDialog, { friends: { commit: async (...args) => {
      sent.push(args);
      if (sent.length === 1) throw new Error('Try again');
    } } });
    check(!dialog().querySelector('select') && dialog().querySelectorAll('input[type=checkbox]').length === 1,
      'Friends polls may set only interim results');
    fill([' Question ', ' One ', ' Two ']);
    flushSync(() => { const control = dialog().querySelector('input[type=checkbox]'); if (control.checked) control.click(); });
    submit();
    await until(() => dialog().querySelector('[role=alert]'), 'Poll rejection did not return to the form');
    submit();
    await until(() => closed === 1, 'Poll creation did not complete');
    const [first, retry] = sent;
    check(first[1] === retry[1] && /^[a-f0-9]{32}$/.test(first[1]) && JSON.stringify(first[0]) === JSON.stringify({
      kind:'poll', title:'Question', options:['One','Two'], showInterim:false,
    }), 'Poll creation must use a stable operation and only the Friends payload');

    show(ChecklistDialog, { serverId:'community', channelId:'channel' });
    check(dialog().querySelector('select'), 'Community checklist still selects mark access');
    flushSync(() => renderer.render(null));
    show(ChecklistDialog, { friends: { commit: async (...args) => sent.push(args) } });
    check(!dialog().querySelector('select') && dialog().querySelector('button[type=submit]').disabled,
      'Friends checklist omits access selection and requires title and item');
    fill([' List ', ' Item ']);
    submit();
    await until(() => closed === 2, 'Checklist creation did not complete');
    check(JSON.stringify(sent[2][0]) === JSON.stringify({ kind:'checklist', title:'List', items:['Item'] }),
      'Friends checklist submitted the wrong fields');
  } finally {
    renderer.unmount();
    host.remove();
  }
}

async function runFirstContactActions() {
  const host = document.body.appendChild(document.createElement('div'));
  const renderer = createRoot(host);
  const originalHasFocus = document.hasFocus;
  document.hasFocus = () => true;
  const signedCard = 'signed synthetic contact card';
  const code = 'A'.repeat(43);
  const route = { origin:'https://relay.example', relayId:'1'.repeat(64), generationId:'2'.repeat(64), tlsFingerprint:'3'.repeat(64) };
  const codePreviews = [], submissions = [];
  let clear;
  const firstContact = { preview:(...args) => deferred(codePreviews, args), queue:(...args) => deferred(submissions, args) };
  const relayChoices = { preview:async () => ({ status:'ready', peerProfileId:peerId, choices:[{ token:'route', route }] }),
    revoke:async () => ({ status:'none' }), apply:async () => ({ status:'selected' }) };
  const show = (access, choices = relayChoices, enabled = true) => flushSync(() => renderer.render(createElement(FriendsContactCardVerifier, {
    inspect:async text => ({ status:text === signedCard ? 'verified-card' : 'invalid-card', profileId:peerId,
      ...(enabled && { canQueueFirstContact:true }) }),
    relayChoices:choices, firstContact:access, onClear:callback => { clear = callback; return () => {}; },
  })));
  const button = label => [...host.querySelectorAll('button')].find(item => item.textContent.trim() === label);
  const password = () => host.querySelector('input[type=password]');
  const confirmation = () => button('Подтвердить отправку запроса');
  const queued = () => host.textContent.includes('Запрос в друзья добавлен в очередь.');
  const reset = () => flushSync(() => clear());
  function verify() {
    flushSync(() => {
      const card = host.querySelector('textarea');
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(card, signedCard);
      card.dispatchEvent(new Event('input', { bubbles:true }));
    });
    flushSync(() => button('Проверить').click());
    return until(() => host.textContent.includes('Подпись карточки действительна.'), 'Missing signed card preview');
  }
  function review() {
    flushSync(() => setInteractiveField(password(), code));
    flushSync(() => button('Проверить код приглашения').click());
  }
  const ready = (token, selected = route) => ({ status:'ready', peerProfileId:peerId, route:selected, token });
  try {
    show(undefined);
    await verify();
    check(!password(), 'Without a qualified bridge, contact cards stay read-only');
    reset();
    show(firstContact, relayChoices, false);
    await verify();
    check(!password(), 'The packaged bridge alone must not offer an invitation code field');
    reset();
    show(firstContact, { ...relayChoices, preview:async () => ({ status:'none' }) });
    await verify();
    check(!password(), 'An unrouted card must not accept a friend code');
    reset();
    show(firstContact);
    await verify();
    await until(password, 'Verified routed card omitted the friend code');
    check(!password().name && password().autocomplete === 'off' && codePreviews.length === 0,
      'Code must be transient and never sent without action');
    flushSync(() => setInteractiveField(password(), code + 'A'));
    check(password().value === '' && button('Проверить код приглашения').disabled, 'An oversized code must not be truncated for review');

    review();
    const mismatched = await request(codePreviews, 0, [signedCard, code]);
    check(password().value === '' && !confirmation() && submissions.length === 0, 'Code must be cleared before native intent resolves');
    mismatched.resolve(ready('foreign', { ...route, generationId:'4'.repeat(64) }));
    await until(() => host.querySelector('[role=alert]'), 'Route mismatch must show a retryable error');
    check(!confirmation(), 'A different route cannot be confirmed');

    review();
    (await request(codePreviews, 1, [signedCard, code])).resolve(ready('q1'));
    await until(confirmation, 'Missing native-confirmation step');
    check(submissions.length === 0 && !queued(), 'A ready intent must not be queued or reported as sent');
    flushSync(() => { const control = confirmation(); control.click(); control.click(); });
    const expired = await request(submissions, 0, ['q1']);
    check(submissions.length === 1 && !queued(), 'Queue confirmation must be single-flight');
    expired.resolve({ status:'expired' });
    await until(() => host.textContent.includes('Срок действия запроса истёк.'), 'Expired intent must allow another preview');
    check(password()?.value === '' && !confirmation(), 'A spent intent cannot be retried directly');

    review();
    (await request(codePreviews, 2, [signedCard, code])).resolve(ready('q2'));
    await until(confirmation, 'Missing retried confirmation');
    flushSync(() => confirmation().click());
    (await request(submissions, 1, ['q2'])).resolve({ status:'queued' });
    await until(queued, 'Success must follow the durable native queue result');
    check(!password() && !confirmation(), 'A queued request must discard its code and token controls');

    reset();
    await verify();
    review();
    const late = await request(codePreviews, 3, [signedCard, code]);
    flushSync(() => window.dispatchEvent(new Event('blur')));
    late.resolve(ready('late'));
    await delay(25);
    check(!password() && !confirmation() && !queued() && !host.textContent.includes(route.origin),
      'Window blur must clear card, code and a late native intent');

    await verify();
    review();
    (await request(codePreviews, 4, [signedCard, code])).resolve(ready('q3'));
    await until(confirmation, 'Missing confirmation before locking');
    flushSync(() => confirmation().click());
    const lateQueue = await request(submissions, 2, ['q3']);
    reset();
    lateQueue.resolve({ status:'queued' });
    await delay(25);
    check(!queued() && !confirmation() && !password() && !host.textContent.includes(route.origin),
      'A durable queue reply must not restore protected results after lock');

    await verify();
    review();
    (await request(codePreviews, 5, [signedCard, code])).resolve({ status:'none' });
    await until(() => !password(), 'A provider without release capability must return to the read-only card');
    check(!confirmation() && !queued() && host.textContent.includes('Подпись карточки действительна.'), 'Read-only card preview must remain visible');
  } finally {
    document.hasFocus = originalHasFocus;
    renderer.unmount();
    host.remove();
  }
}

async function runOwnInvitationActions() {
  const host = document.body.appendChild(document.createElement('div'));
  const renderer = createRoot(host);
  const previousDesktop = window.desktop;
  const previousHasFocus = document.hasFocus;
  document.hasFocus = () => true;
  const cards = [], copies = [], routes = [], invites = [], issues = [], revokes = [];
  const clears = new Set();
  const ownCard = 'signed identity-only own card';
  const routedCard = 'signed routed card';
  const code = 'A'.repeat(43);
  const expiry = Date.now() + 60_000;
  const routeA = { origin:'https://relay-a.example', relayId:'1'.repeat(64), generationId:'2'.repeat(64), tlsFingerprint:'3'.repeat(64) };
  const routeB = { ...routeA, origin:'https://relay-b.example', relayId:'4'.repeat(64) };
  window.desktop = {
    getFriendsIdentity:async () => ({ profileId }), createFriendsIdentity:async () => ({ profileId }),
    onFriendsHistoryCleared(callback) { clears.add(callback); return () => clears.delete(callback); },
    showFriendsContactCard:(...args) => deferred(cards, args), copyShownFriendsContactCard:(...args) => deferred(copies, args),
    listFriendsOwnInviteRoutes:(...args) => deferred(routes, args), listFriendsOwnInvites:(...args) => deferred(invites, args),
    issueFriendsOwnInvite:(...args) => deferred(issues, args), revokeFriendsOwnInvite:(...args) => deferred(revokes, args),
  };
  const dialog = () => host.querySelector('dialog[open]');
  const button = (text, scope = host) => [...scope.querySelectorAll('button')].find(item => item.textContent.trim() === text);
  const enabled = (text, scope = host) => {
    const control = button(text, scope);
    return control && !control.disabled && control.getAttribute('aria-disabled') !== 'true' ? control : undefined;
  };
  const press = async (text, scope = host) => { const control = await until(() => enabled(text, scope), 'Missing action ' + text); control.click(); };
  const shown = value => [...(dialog()?.querySelectorAll('input, textarea') ?? [])].some(input => input.value === value);
  const routePage = (entries, nextCursor = null) => ({ status:'ready', routes:entries, nextCursor });
  const invitationPage = (entries, nextCursor = null) => ({ status:'ready', invites:entries, nextCursor });
  const invitation = (token, expiresAtMs = expiry) => ({ token, createdAtMs:expiry - 30_000, expiresAtMs });
  const issued = { status:'issued', cardText:routedCard, friendCode:code, expiresAtMs:expiry };
  const call = async (queue, index, args) => {
    const kind = new Map([[cards,'card'], [copies,'copy'], [routes,'routes'], [invites,'invites'], [issues,'issue'], [revokes,'revoke']]).get(queue);
    try { return await request(queue, index, args); } catch (error) { throw new Error(kind + ': ' + error.message); }
  };
  try {
    flushSync(() => renderer.render(createElement(FriendsProfile, { ...getFriendsProfileAccess(), page:'profile', onCreated() {} })));
    await press('Моя карточка профиля');
    (await call(cards, 0, [profileId])).resolve({ text:ownCard, expiresAtMs:expiry });
    await until(() => shown(ownCard), 'Missing identity-only card');
    check(routes.length === 0 && !host.textContent.includes('Приглашения в друзья'), 'An unqualified own card must not disclose invitation controls');
    await press('Скопировать карточку');
    (await call(copies, 0, [profileId, ownCard])).resolve();
    await press('Закрыть');
    await until(() => !dialog(), 'The own card should close normally');

    await press('Моя карточка профиля');
    (await call(cards, 1, [profileId])).resolve({ text:ownCard, expiresAtMs:expiry, inviteCodesAvailable:true });
    (await call(routes, 0, [profileId, null])).resolve(routePage([{ token:'a', route:routeA }], 'route-next'));
    await until(() => button(routeA.origin), 'Missing admitted route');
    check(invites.length === 0 && issues.length === 0 && !button('Выпустить приглашение'), 'Own invite requires an explicit route selection');
    await press('Следующая страница Relay');
    (await call(routes, 1, [profileId, 'route-next'])).resolve(routePage([{ token:'b', route:routeB }]));
    await until(() => button(routeB.origin), 'Missing next Relay page');
    check(!button(routeA.origin), 'Previous Relay tokens should no longer be actionable');
    await press(routeB.origin);
    (await call(invites, 0, ['b', null])).resolve({ status:'unavailable' });
    await until(() => host.textContent.includes('Не удалось загрузить историю приглашений.'), 'Missing current-route history failure');
    check(button('Выпустить приглашение')?.getAttribute('aria-disabled') === 'true', 'Unavailable invitation history must block issuance');
    flushSync(() => button('Выпустить приглашение').click());
    check(issues.length === 0, 'The issuance guard must reject a click until current-route history is ready');
    await press('Повторить');
    (await call(invites, 1, ['b', null])).resolve(invitationPage([invitation('old', null)], 'invite-next'));
    await until(() => host.textContent.includes('Срок действия неизвестен.') && host.textContent.includes('Попытка выпуска'),
      'Unknown prior issuance should remain revocable without claiming confirmed issuance');
    check(!shown(code) && !shown(routedCard) && issues.length === 0, 'Listing prior issues must not reveal a bearer');

    await press('Следующая страница приглашений');
    (await call(invites, 2, ['b', 'invite-next'])).resolve(invitationPage([invitation('second')]));
    await press('Отозвать');
    check(revokes.length === 0, 'Revocation must wait for confirmation');
    await press('Подтвердить отзыв');
    (await call(revokes, 0, ['second'])).resolve({ status:'revoked' });
    (await call(invites, 3, ['b', null])).resolve(invitationPage([]));
    await until(() => host.textContent.includes('Приглашение отозвано.'), 'Missing confirmed revocation result');

    const start = await until(() => enabled('Выпустить приглашение'), 'Missing explicit issue button');
    flushSync(() => { start.click(); start.click(); });
    const unknown = await call(issues, 0, ['b']);
    check(issues.length === 1 && !shown(code), 'A pending issue must not reveal a code or duplicate');
    unknown.resolve({ status:'indeterminate' });
    (await call(invites, 4, ['b', null])).resolve(invitationPage([invitation('unknown', null)]));
    await until(() => host.textContent.includes('Не удалось подтвердить выпуск.'), 'Unknown issuance must remain explicit');
    check(!shown(code) && !shown(routedCard), 'An unknown issuance cannot reveal earlier material');

    await press('Выпустить приглашение');
    (await call(issues, 1, ['b'])).resolve(issued);
    (await call(invites, 5, ['b', null])).resolve(invitationPage([invitation('new')]));
    await until(() => shown(code) && shown(routedCard) && shown(ownCard), 'Only the newly issued code and routed card should be shown beside the identity card');
    const codeField = [...dialog().querySelectorAll('input')].find(input => input.value === code);
    codeField.focus();
    check(codeField.readOnly && codeField.selectionStart === 0 && codeField.selectionEnd === code.length,
      'Focusing the code must select it for explicit copying');
    await press('Скопировать карточку');
    (await call(copies, 1, [profileId, ownCard])).resolve();

    await press('Выпустить приглашение');
    const late = await call(issues, 2, ['b']);
    flushSync(() => window.dispatchEvent(new Event('blur')));
    late.resolve(issued);
    await until(() => !dialog(), 'Privacy blur must dismiss the entire own-card dialog');
    await delay(20);
    check(!dialog() && invites.length === 6, 'A late issue after blur must not expose or reread invitation data');
  } finally {
    renderer.unmount();
    host.remove();
    window.desktop = previousDesktop;
    document.hasFocus = previousHasFocus;
  }
  check(clears.size === 0, 'Own invitation UI leaked its privacy subscription');
}

async function runPeerProfileActions() {
  const host = document.body.appendChild(document.createElement('div'));
  const renderer = createRoot(host);
  const previousDesktop = window.desktop;
  const previousHasFocus = document.hasFocus;
  const clears = new Set(), updates = new Set(), reads = [], shares = [], publications = [], resumed = [];
  const profileAction = () => host.querySelector('.friends-peer-profile-open');
  const dialog = () => host.querySelector('dialog.friends-peer-profile[open]');
  const unavailablePresence = 'Статус недоступен';
  const shareAction = () => [...(dialog()?.querySelectorAll('button') ?? [])]
    .find(button => button.textContent === 'Поделиться своим профилем');
  document.hasFocus = () => true;
  window.desktop = {
    getFriendsIdentity:async () => ({ profileId }), createFriendsIdentity:async () => ({ profileId }),
    onFriendsHistoryCleared(callback) { clears.add(callback); return () => clears.delete(callback); },
    listFriendsConversations:async () => ({ status:'ready', peers:[], nextCursor:null }),
    readFriendsHistory:async () => ({ status:'unavailable' }),
    openFriendsConversation:async () => ({ status:'unavailable' }),
    resumeFriendsConversation:(...args) => deferred(resumed, args),
    onFriendsDirectoryChanged(callback) { updates.add(callback); return () => updates.delete(callback); },
    getFriendsPeerProfile:(...args) => deferred(reads, args),
    shareFriendsProfile:(...args) => deferred(shares, args),
    getFriendsProfilePublication:(...args) => deferred(publications, args),
  };
  function render(key) {
    flushSync(() => renderer.render(createElement(FriendsProfile, { ...getFriendsProfileAccess(), key, page:'friends', onCreated() {} })));
  }
  const page = { status:'ready', peerId, alias:'Profile exchange contact', items:[], nextCursor:null };
  const ready = {
    status:'ready', details:{ nickname:'Verified profile name', bio:'Verified biography', customStatus:'Verified custom status',
      avatar:'https://external.example/avatar', presence:'Do not show presence' },
  };
  try {
    render('unsupported');
    (await request(resumed, 0, [])).resolve(page);
    await until(() => host.textContent.includes(page.alias), 'Unqualified conversation did not resume');
    check(!profileAction() && reads.length === 0, 'Unqualified conversation offered profile exchange');
    render('qualified');
    (await request(resumed, 1, [])).resolve({ ...page, profileExchange:true });
    const open = await until(profileAction, 'Qualified conversation lacked a profile action');
    check(reads.length === 0 && shares.length === 0 && publications.length === 0, 'Resuming a conversation touched profiles');
    open.click();
    const readProfile = await request(reads, 0, [peerId]);
    await until(dialog, 'Peer profile dialog did not open');
    check(shareAction().disabled, 'Profile share was enabled while loading');
    check(!dialog().textContent.includes(unavailablePresence), 'An unfinished profile read was presented as unavailable presence');
    readProfile.resolve(ready);
    await until(() => dialog()?.textContent.includes('Verified custom status'), 'Verified details were not displayed');
    check(dialog().textContent.includes('Verified profile name') && dialog().textContent.includes('Verified biography') &&
      dialog().textContent.includes(unavailablePresence) && !dialog().textContent.includes('Профиль друга пока недоступен.') &&
      !dialog().textContent.includes('Do not show presence') && !dialog().querySelector('img') &&
      shares.length === 0 && publications.length === 0,
    'Peer profile exposed non-profile data or shared without consent');
    shareAction().click();
    shareAction().click();
    (await request(shares, 0, [peerId])).resolve({ status:'queued' });
    await until(() => dialog()?.textContent.includes('Профиль добавлен в очередь.'), 'Queued profile was not identified');
    check(shares.length === 1 && shareAction().disabled && !dialog().textContent.includes('Профиль принят узлом доставки.'),
      'Queue was mistaken for relay acceptance or allowed a duplicate share');
    (await request(publications, 0, [peerId])).resolve({ status:'queued' });
    (await request(publications, 1, [peerId])).resolve({ status:'submitted' });
    await until(() => dialog()?.textContent.includes('Профиль принят узлом доставки.'), 'Relay acceptance was not identified');
    dialog().querySelector('[aria-label="Закрыть"]').click();
    await until(() => !dialog() && document.activeElement === open, 'Closing profile did not return focus');

    open.click();
    const lateRead = await request(reads, 1, [peerId]);
    await until(dialog, 'Second profile dialog did not open');
    for (const clear of [...clears]) clear();
    lateRead.resolve(ready);
    await until(() => !dialog() && !profileAction(), 'Privacy clear did not close peer profile');
    check(!host.textContent.includes('Verified profile name'), 'A late profile read survived privacy clear');

    render('reopened');
    (await request(resumed, 2, [])).resolve({ ...page, peerId:secondPeer, profileExchange:true });
    (await until(profileAction, 'Second peer lacked a profile action')).click();
    (await request(reads, 2, [secondPeer])).resolve({ status:'unavailable' });
    await until(() => dialog()?.textContent.includes('Профиль друга пока недоступен.'), 'No safe state for unknown peer profile');
    shareAction().click();
    (await request(shares, 1, [secondPeer])).resolve({ status:'queued' });
    const latePublication = await request(publications, 2, [secondPeer]);
    dialog().querySelector('[aria-label="Закрыть"]').click();
    await until(() => !dialog(), 'Queued profile dialog did not close');
    profileAction().click();
    (await request(reads, 3, [secondPeer])).resolve({ status:'unavailable' });
    latePublication.resolve({ status:'submitted' });
    await until(() => dialog()?.textContent.includes('Профиль друга пока недоступен.'), 'Reopened dialog did not read peer profile');
    check(!dialog().textContent.includes('Профиль принят узлом доставки.') && publications.length === 3,
      'A late publication result survived closing the dialog');
    shareAction().click();
    const lateShare = await request(shares, 2, [secondPeer]);
    window.dispatchEvent(new Event('blur'));
    lateShare.resolve({ status:'submitted' });
    await until(() => !dialog() && !profileAction(), 'Foreground clear did not close peer profile');
    check(!host.textContent.includes('Профиль принят узлом доставки.'), 'A late share result survived foreground clear');

    render('visible-presence');
    (await request(resumed, 3, [])).resolve({ ...page, profileExchange:true });
    (await until(profileAction, 'Peer presence card did not open')).click();
    (await request(reads, 4, [peerId])).resolve({ status:'ready', presence:{
      mode:'available', lastActivityAtMs:Date.now()-1_000, expiresAtMs:Date.now()+10_000,
    } });
    await until(() => dialog()?.textContent.includes('Готов общаться') && dialog()?.querySelector('time'), 'Fresh verified presence was hidden');
    check(!dialog().textContent.includes('Профиль друга пока недоступен.'), 'Presence-only card was mistaken for a missing profile');
    for (const update of updates) update();
    const policyChange = await request(reads, 5, [peerId]);
    await until(() => !dialog()?.querySelector('time'), 'A changed presence policy kept cached activity during refresh');
    check(!dialog().textContent.includes(unavailablePresence), 'Presence refresh published a final state before the reply');
    policyChange.resolve({ ...ready, presence:{mode:'away', expiresAtMs:Date.now()+150} });
    await until(() => dialog()?.textContent.includes('Отошел'), 'Current visible mode was not shown');
    check(!dialog().querySelector('time') && !dialog().textContent.includes('Последняя активность'), 'Opt-out still showed activity');
    await until(() => dialog()?.textContent.includes(unavailablePresence) && !dialog().textContent.includes('Отошел'),
      'Expired presence did not become unavailable');
    check(dialog().textContent.includes('Verified profile name'), 'Presence expiry removed independently shared profile details');
    for (const update of updates) update();
    (await request(reads, 6, [peerId])).resolve({ ...ready, presence:{mode:'dnd', expiresAtMs:Date.now()+10_000} });
    await until(() => dialog()?.textContent.includes('Не беспокоить') && !dialog().textContent.includes(unavailablePresence),
      'A new verified pulse did not replace unavailable presence');
    for (const update of updates) update();
    (await request(reads, 7, [peerId])).resolve(ready);
    await until(() => dialog()?.textContent.includes(unavailablePresence), 'Absent presence did not become unavailable after refresh');
    check(!dialog().querySelector('time') && !dialog().textContent.includes('Невидимый') &&
      !dialog().textContent.includes('Не беспокоить') && !dialog().textContent.includes('Не в сети'),
    'Absent presence revealed a reason or retained a positive status');
  } finally {
    flushSync(() => renderer.unmount());
    host.remove();
    window.desktop = previousDesktop;
    document.hasFocus = previousHasFocus;
  }
  check(clears.size === 0 && updates.size === 0, 'Peer profile leaked its privacy or activity subscription');
}

async function runFirstDeviceUnavailable() {
  const host = document.createElement('div');
  document.body.append(host);
  const renderer = createRoot(host);
  const previousDesktop = window.desktop;
  const previousHasFocus = document.hasFocus;
  const previews = [];
  let applied = 0;
  let response = { status:'policy-required' };
  document.hasFocus = () => true;
  window.desktop = {
    ...previousDesktop,
    async friendsFirstDeviceSetupPreview(id) {
      previews.push(id);
      if (response instanceof Error) throw response;
      return response;
    },
    async friendsFirstDeviceSetupApply() {
      applied++;
      return { status:'ready' };
    },
  };
  function render(key) {
    renderer.render(createElement(FriendsProfile, { ...getFriendsProfileAccess(), key, page:'profile', onCreated() {} }));
  }
  const prepareLabel = 'Подготовить это устройство';
  const policyNotice = 'Подготовка устройства Friends пока недоступна.';
  const unavailableNotice = 'Не удалось проверить готовность устройства Friends.';
  try {
    render('stock');
    await until(() => shown(policyNotice), 'Unavailable stock preparation was silent');
    check(host.querySelector('input[readonly]')?.value === profileId && !button(prepareLabel) && !button(labels.retry),
      'Stock preparation removed the profile or exposed an unsupported action');
    response = { status:'unavailable' };
    render('unavailable');
    await until(() => shown(unavailableNotice), 'Missing storage/provider did not show a status');
    check(!button(prepareLabel), 'Missing storage/provider exposed setup');
    response = new Error('private fixture diagnostic');
    await click(labels.retry);
    await until(() => previews.length === 3 && shown(unavailableNotice), 'IPC rejection lost the retry status');
    check(!shown('private fixture diagnostic'), 'An internal error appeared in the renderer');
    response = { status:'setup-required', token:'explicit-fixture-token' };
    await click(labels.retry);
    await until(() => button(prepareLabel), 'A successful retry did not reveal the explicit setup action');
    check(!shown(unavailableNotice) && !shown(policyNotice) && applied === 0 && previews.every(id => id === profileId),
      'Retry changed the profile, retained stale state or attempted setup without user consent');
  } finally {
    flushSync(() => renderer.unmount());
    host.remove();
    window.desktop = previousDesktop;
    document.hasFocus = previousHasFocus;
  }
}

async function runIdentityRecovery() {
  const host = document.createElement('div');
  document.body.append(host);
  const renderer = createRoot(host);
  const previousDesktop = window.desktop;
  const calls = [];
  const links = [];
  let known = null;
  let authorizedDevices = 0;
  window.desktop = {
    async getFriendsIdentity() { return known; },
    async createFriendsIdentity() { throw new Error('Recovery must not create a new profile'); },
    friendsIdentityRecovery: (...args) => deferred(calls, args),
    linkFriendsDevice: (...args) => deferred(links, args),
    async listFriendsOwnDevices() { throw new Error('Recovered profile exposed the device roster'); },
    onFriendsHistoryCleared() { return () => {}; },
  };
  function render(key) {
    renderer.render(createElement(FriendsProfile, {
      ...getFriendsProfileAccess(), key, page:'profile', onCreated() { authorizedDevices++; },
    }));
  }
  try {
    render('initial');
    await click('Восстановить Paw по коду из буфера обмена');
    (await request(calls, 0, ['restore'])).resolve({ status:'invalid-code' });
    await until(() => shown('Скопируйте свой код восстановления Paw и повторите попытку.'), 'A malformed code had no status');
    await click('Восстановить Paw по коду из буфера обмена');
    (await request(calls, 1, ['restore'])).resolve({ status:'recovered', profileId });
    const message = 'Профиль Paw восстановлен. Для переписки потребуется авторизовать это устройство отдельно.';
    await until(() => shown(message) && host.querySelector('input[readonly]')?.value === profileId, 'The recovered profile was not shown');
    check(!button('Мои устройства Paw') && !button('Создать личный профиль'), 'Recovery exposed ordinary profile actions');
    known = { profileId, recoveryRequired:true };
    render('restart');
    await until(() => shown(message), 'A restarted renderer lost the recovery requirement');
    await click('Показать код восстановления Paw');
    (await request(calls, 2, ['show', profileId])).resolve({ status:'shown' });
    check(!host.querySelector('textarea'), 'A secret recovery code field appeared in the renderer');
    await click('Авторизовать это устройство Paw');
    const linking = await until(() => host.querySelector('dialog.friends-device-link'), 'Recovery device authorization did not open');
    check(linking.getAttribute('aria-label') === 'Авторизовать это устройство Paw', 'Recovery opened ordinary profile creation');
    await click('У меня есть код подтверждения привязки');
    const field = await until(() => linking.querySelector('textarea:not([readonly])'), 'Recovery link resume field did not open');
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(field, 'signed-recovery-device-result');
    field.dispatchEvent(new Event('input', { bubbles:true }));
    await click('Проверить подтверждение');
    (await request(links, 0, ['adopt', 'signed-recovery-device-result'])).resolve({ status:'linked', profileId });
    await until(() => !shown(message) && !host.querySelector('dialog.friends-device-link'),
      'Recovered identity did not transition to the authorized profile');
    check(authorizedDevices === 1 && button('Добавить устройство Paw') && !button('Создать личный профиль'),
      'Recovered profile did not resume normal navigation');
  } finally {
    flushSync(() => renderer.unmount());
    host.remove();
    window.desktop = previousDesktop;
  }
}

async function runNotificationTargetNavigation() {
  const host = document.createElement('div');
  document.body.append(host);
  const renderer = createRoot(host);
  const opens = [];
  const handled = [];
  const clearCallbacks = new Set();
  const first = { peerId, messageId: '4'.repeat(64) };
  const recent = { peerId, messageId: '7'.repeat(64) };
  const second = { peerId: secondPeer, messageId: '5'.repeat(64) };
  const callbacks = {
    list: () => { throw new Error('Notification routing opened an unrelated list'); },
    read: () => { throw new Error('Notification routing opened unscoped history'); },
    open: (...args) => deferred(opens, args),
    onClear(callback) {
      clearCallbacks.add(callback);
      return () => clearCallbacks.delete(callback);
    },
  };
  const access = getFriendsProfileAccess();
  function render(notificationTarget) {
    renderer.render(createElement(FriendsProfile, { ...access, history: callbacks, page: 'friends',
      notificationTarget, onNotificationHandled: messageId => handled.push(messageId), onCreated() {} }));
  }
  try {
    render(first);
    const opening = await request(opens, 0, [peerId, null]);
    render(undefined);
    opening.resolve({ status:'ready', peerId, nextCursor:'notification-older-page', items:[{
      messageId:first.messageId, text:'Same ID in outgoing history', direction:'outgoing', sequence:null,
      sentAtMs:500, deliveryStatus:'device-delivered',
    }] });
    (await request(opens, 1, [peerId, 'notification-older-page'])).resolve({
      ...history('4', 'Synthetic selected notification'), peerId,
    });
    await until(() => host.contains(document.activeElement) &&
      document.activeElement.textContent.includes('Synthetic selected notification'),
      'Notification did not focus the exact incoming message on an older page');
    render(recent);
    const refresh = await request(opens, 2, [peerId, null]);
    render(undefined);
    refresh.resolve({ ...history('7', 'Synthetic newer notification before live update'), peerId });
    await until(() => host.contains(document.activeElement) &&
      document.activeElement.textContent.includes('Synthetic newer notification before live update'),
      'Notification to an already open conversation did not refresh its newest page');
    render(second);
    (await request(opens, 3, [secondPeer, null])).resolve({
      ...history('6', 'Synthetic current notification conversation', 'notification-pending-page'), peerId:secondPeer,
    });
    const pending = await request(opens, 4, [secondPeer, 'notification-pending-page']);
    render(undefined);
    for (const clear of clearCallbacks) clear();
    pending.resolve({ ...history('5', 'Synthetic stale notification'), peerId: secondPeer });
    await delay(65);
    check(JSON.stringify(handled) === JSON.stringify([first.messageId, recent.messageId, second.messageId]) &&
      opens.length === 5 && !host.textContent.includes('Synthetic stale notification'),
      'Notification routing repeated an activation or revealed it after foreground loss');
  } finally {
    flushSync(() => renderer.unmount());
    host.remove();
  }
}

async function runAuthenticatedTextMutationActions() {
  const host = document.createElement('div');
  document.body.append(host);
  const renderer = createRoot(host);
  const opens = [], mutations = [], deltas = [];
  const clearCallbacks = new Set();
  const token = '9'.repeat(32);
  const messageId = '8'.repeat(64);
  const target = { peerId, messageId };
  const callbacks = {
    list: () => { throw new Error('Text mutation unexpectedly reopened the list'); },
    read: () => { throw new Error('Text mutation unexpectedly opened local-only history'); },
    open: (...args) => deferred(opens, args),
    readUpdates: (...args) => deferred(deltas, args),
    onActivity: () => () => {},
    mutateText: (...args) => deferred(mutations, args),
    removeMessage: () => { throw new Error('Remote deletion used local history removal'); },
    onClear(callback) { clearCallbacks.add(callback); return () => clearCallbacks.delete(callback); },
  };
  const access = getFriendsProfileAccess();
  function render(notificationTarget) {
    renderer.render(createElement(FriendsProfile, { ...access, history: callbacks, page: 'friends',
      notificationTarget, onNotificationHandled() {}, onCreated() {} }));
  }
  const menuItem = text => [...document.querySelectorAll('[role=menuitem]')].find(item => item.textContent.trim() === text);
  const dialog = label => host.querySelector('dialog[open][aria-label="' + label + '"]');
  function rowMenu() {
    const row = host.querySelector('.friends-outgoing-message');
    row.dispatchEvent(new MouseEvent('contextmenu', { clientX:20, clientY:20, bubbles:true, cancelable:true }));
  }
  try {
    render(target);
    const opening = await request(opens, 0, [peerId, null]);
    render(undefined);
    const original = { messageId, direction:'outgoing', sequence:null, text:'Original text', canMutateText:true,
      sentAtMs:1000, deliveryStatus:'device-delivered' };
    const response = { messageId:'7'.repeat(64), sequence:1, text:'An incoming reply',
      replyTo:{ messageId, direction:'outgoing', status:'available', preview:original.text } };
    opening.resolve({ status:'ready', peerId, deliveryToken:token, canMutateText:true, nextCursor:null, outgoingHistory:true,
      updateCursor:'live-quote-start', items:[original, response] });
    const quote = () => host.querySelector('.chat-reply-quote .chat-reply-text');
    await until(() => quote()?.textContent === original.text, 'Original quote missing for author edit');
    const changed = 'Changed quote ||private update' + ' secret'.repeat(50) + '||';
    (await request(deltas, 0, [peerId, token, 'live-quote-start'])).resolve({ status:'ready', items:[],
      changedItems:[{ ...original, text:changed, edited:true }], updateCursor:'live-quote-next', hasMore:false });
    await until(() => quote()?.textContent === 'Changed quote Спойлер', 'Live edit exposed or lost the quote spoiler');
    check(!quote().textContent.includes('private update'), 'The reply preview retained the hidden part of the edit');
    rowMenu();
    const edit = await until(() => menuItem('Редактировать сообщение'), 'Author edit not exposed');
    check(menuItem('Удалить у всех') && menuItem('Удалить сообщение'), 'Remote and local removal were conflated');
    edit.click();
    const editDialog = await until(() => dialog('Редактировать сообщение'), 'Author confirmation did not open');
    const textarea = editDialog.querySelector('textarea');
    check(textarea.value === changed, 'Author editor used stale or unbound text');
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(textarea, 'Updated text');
    textarea.dispatchEvent(new Event('input', { bubbles:true }));
    editDialog.querySelector('button[type=submit]').click();
    (await request(mutations, 0, [{ peerId, token, messageId, action:'edit', text:'Updated text' }])).resolve({ status:'unavailable' });
    await until(() => editDialog.textContent.includes('Не удалось отправить изменение сообщения.'), 'Refused change was shown as successful');
    [...editDialog.querySelectorAll('button')].find(button => button.textContent.trim() === 'Отмена').click();
    await until(() => !dialog('Редактировать сообщение'), 'Editor could not be dismissed');
    rowMenu();
    (await until(() => menuItem('Удалить у всех'), 'Author delete not exposed')).click();
    const deletion = await until(() => dialog('Удалить у всех'), 'Author deletion confirmation did not open');
    deletion.querySelector('button[type=submit]').click();
    const pending = await request(mutations, 1, [{ peerId, token, messageId, action:'delete' }]);
    for (const clear of clearCallbacks) clear();
    pending.resolve({ status:'queued' });
    await delay(65);
    check(!dialog('Удалить у всех') && !host.textContent.includes('Changed quote'), 'Locked conversation retained a pending deletion');
  } finally {
    flushSync(() => renderer.unmount());
    host.remove();
  }
}

async function runMutationOnlyMessageMenu() {
  const host = document.body.appendChild(document.createElement('div'));
  const renderer = createRoot(host);
  const opens = [], mutations = [];
  const messageId = 'c'.repeat(64), token = '6'.repeat(32);
  const callbacks = { list:() => { throw Error('Mutation-only action opened the list'); },
    read:() => { throw Error('Mutation-only action opened local history'); },
    open:(...args) => deferred(opens,args), mutateText:(...args) => deferred(mutations,args),
    onClear:() => () => {}, runConversationOperation:operation => operation() };
  try {
    renderer.render(createElement(FriendsConversations, { ...callbacks, notificationTarget:{ peerId, messageId } }));
    const opening = await request(opens, 0, [peerId, null]);
    renderer.render(createElement(FriendsConversations, callbacks));
    opening.resolve({ status:'ready', peerId, deliveryToken:token, canMutateText:true, nextCursor:null, items:[{
      messageId, direction:'outgoing', sequence:null, text:'Author text', sentAtMs:1000, canMutateText:true,
    }] });
    const row = await until(() => host.querySelector('.friends-outgoing-message'), 'Mutation-only row missing');
    check(row.tabIndex === 0, 'Mutation-only message cannot receive keyboard focus');
    row.focus();
    row.dispatchEvent(new KeyboardEvent('keydown', { key:'ContextMenu', bubbles:true, cancelable:true }));
    const action = await until(() => [...host.querySelectorAll('[role=menuitem]')]
      .find(button => button.textContent.trim() === 'Удалить у всех'), 'Protected mutation menu is inaccessible by keyboard');
    check(host.querySelectorAll('[role=menuitem]').length === 2 &&
      ![...host.querySelectorAll('[role=menuitem]')].some(button => button.textContent.includes('Удалить сообщение')),
    'Mutation-only menu offered unrelated local removal or omitted edit');
    action.click();
    const dialog = await until(() => host.querySelector('dialog[open][aria-label="Удалить у всех"]'),
      'Mutation-only delete did not open its confirmation');
    dialog.querySelector('button[type=submit]').click();
    (await request(mutations, 0, [{ peerId, token, messageId, action:'delete' }])).resolve({ status:'unavailable' });
    await until(() => dialog.textContent.includes('Не удалось отправить изменение сообщения.'),
      'Protected refusal was shown as successful');
  } finally {
    flushSync(() => renderer.unmount());
    host.remove();
  }
}

async function runWindowsNotificationAvailability() {
  const host = document.createElement('div');
  document.body.append(host);
  const renderer = createRoot(host);
  const previous = window.desktop.onFriendsNotificationOpen;
  const previousCapabilities = window.desktop.getFriendsWindowsNotificationCapabilities;
  window.desktop.onFriendsNotificationOpen = () => () => {};
  function render(key, capabilities) {
    window.desktop.getFriendsWindowsNotificationCapabilities = async () => capabilities;
    renderer.render(createElement(FriendsNotificationDialog, { key, peerId: null,
      get: async () => ({ status:'ready', preferences:{ mode:'all', preview:'full', muteUntilMs:null } }),
      set: () => { throw new Error('Viewing capabilities must not write preferences'); }, onClear: () => () => {},
      onClose() {}, onPrivacyDismiss() {} }));
  }
  try {
    render('available', { available:true, markRead:true });
    await until(() => host.textContent.includes('из уведомления, если это текст.'), 'The Windows read action omitted its text-only scope');
    check(!host.textContent.includes('Только имя') && host.textContent.includes('ответить можно в диалоге.'),
      'Windows notification settings allowed a private preview or implied quick reply');
    render('unavailable', { available:false, markRead:false });
    await until(() => host.textContent.includes('Системные уведомления Windows недоступны на этом устройстве.'), 'The disabled native runtime looked available');
    check(!host.textContent.includes('пометить прочитанным') && !host.textContent.includes('Только имя'), 'A disabled native runtime exposed actions or preview controls');
  } finally {
    if (previous === undefined) delete window.desktop.onFriendsNotificationOpen;
    else window.desktop.onFriendsNotificationOpen = previous;
    if (previousCapabilities === undefined) delete window.desktop.getFriendsWindowsNotificationCapabilities;
    else window.desktop.getFriendsWindowsNotificationCapabilities = previousCapabilities;
    flushSync(() => renderer.unmount());
    host.remove();
  }
}

async function runFriendsTypingLifecycle() {
  const host = document.createElement('div');
  document.body.append(host);
  const renderer = createRoot(host);
  const opens = [], subscriptions = [], publications = [];
  const clears = new Set();
  const token = '7'.repeat(32);
  const access = getFriendsProfileAccess();
  const historyAccess = {
    list: () => { throw new Error('Typing opened an unrelated list'); },
    read: () => { throw new Error('Typing opened unscoped history'); },
    open: (...args) => deferred(opens, args),
    saveDraft: async () => ({ status:'saved' }),
    send: () => { throw new Error('Typing submitted a durable message'); },
    onClear(callback) { clears.add(callback); return () => clears.delete(callback); },
  };
  const subscribe = (scope, signal, observe) => subscriptions.push({ scope, signal, observe });
  const enabled = { subscribe };
  const disabled = { subscribe, enabled:false };
  const indicator = () => host.querySelector('.chat-composer-activity');
  function render(typing, target) {
    renderer.render(createElement(FriendsProfile, { ...access, history: { ...historyAccess, typing }, page:'friends',
      notificationTarget:target, onNotificationHandled() {}, onCreated() {} }));
  }
  async function switchTo(peer, index, typing) {
    render(typing, { peerId:peer, messageId:String(index + 6).repeat(64) });
    const opening = await request(opens, index, [peer, null]);
    render(typing);
    opening.resolve({ status:'ready', peerId:peer, deliveryToken:token,
      draft:'Saved draft', draftToken:'draft-grant', sendToken:'send-grant', items:[], nextCursor:null });
    return until(() => host.querySelector('.friends-draft-editor textarea'), 'Typing composer did not open');
  }
  function input(field, value) {
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(field, value);
    field.dispatchEvent(new Event('input', { bubbles:true }));
  }
  function connect(subscription) {
    const session = { publish(signal) { publications.push(signal); } };
    subscription.observe({ type:'connected', session });
    return session;
  }
  const pulse = (subscription, session, lifetime) => subscription.observe({ type:'typing', session, expiresAtMs:Date.now() + lifetime });
  try {
    const field = await switchTo(peerId, 0, enabled);
    const first = await until(() => subscriptions[0], 'Default-on qualified typing did not subscribe');
    check(first.scope.peerId === peerId && first.scope.token === token && publications.length === 0,
      'Typing used a different conversation or disclosed a restored draft');
    const initial = connect(first);
    input(field, 'S'); input(field, 'Syn'); input(field, 'Synthetic typing fixture');
    check(publications.length === 0, 'Typing published without debounce');
    await until(() => publications.length === 1, 'Typing did not coalesce the input into one pulse');
    check(publications[0] instanceof AbortSignal, 'Typing passed content to the live capability');
    input(field, 'Next change');
    input(field, '');
    pulse(first, initial, 180);
    await until(indicator, 'Current incoming pulse was not shown');
    await until(() => !indicator(), 'Typing did not expire');
    pulse(first, initial, -1);
    pulse(first, initial, 10000);
    await delay(50);
    check(!indicator() && publications.length === 1, 'Invalid expiry or cleared input produced typing');

    input(field, 'Dropped on reconnect');
    first.observe({ type:'closed', session:initial });
    const reconnected = connect(first);
    first.observe({ type:'connected', session:initial });
    pulse(first, initial, 1000);
    await delay(270);
    check(publications.length === 1 && publications[0].aborted && !indicator(), 'Reconnection accepted old activity or replayed pending input');
    pulse(first, reconnected, 1200);
    await until(indicator, 'Fresh authenticated scope after reconnect was ignored');
    render(disabled);
    await until(() => first.signal.aborted && !indicator(), 'Disabling typing left the lease or indicator active');
    pulse(first, reconnected, 1000);
    await delay(40);
    check(subscriptions.length === 1 && !indicator(), 'Disabled typing reused the old subscription');

    render(enabled);
    const second = await until(() => subscriptions[1], 'Reenabled typing did not reopen its scope');
    const secondSession = connect(second);
    pulse(second, secondSession, 1800);
    await until(indicator, 'Reenabled typing ignored a fresh incoming event');
    await switchTo(secondPeer, 1, enabled);
    const third = await until(() => subscriptions[2], 'Navigation did not rescope typing');
    check(second.signal.aborted && third.scope.peerId === secondPeer && !indicator(), 'Navigation exposed the previous conversation activity');
    const thirdSession = connect(third);
    pulse(third, thirdSession, 1800);
    await until(indicator, 'New conversation typing remained unavailable');
    window.dispatchEvent(new Event('blur'));
    await until(() => third.signal.aborted && !indicator(), 'Loss of foreground retained typing');
    pulse(third, thirdSession, 1000);
    window.dispatchEvent(new Event('focus'));
    await delay(50);
    check(subscriptions.length === 3 && !indicator(), 'Focus alone reopened an invalidated conversation');
    await switchTo(secondPeer, 2, enabled);
    const fourth = await until(() => subscriptions[3], 'Foreground transition did not open a new typing scope');
    const fourthSession = connect(fourth);
    check(!indicator(), 'Old typing reappeared after foreground transition');
    pulse(fourth, fourthSession, 1000);
    await until(indicator, 'New foreground typing ignored a fresh event');
    for (const clear of clears) clear();
    pulse(fourth, fourthSession, 1000);
    window.dispatchEvent(new Event('focus'));
    await until(() => fourth.signal.aborted && !indicator(), 'Lock left typing active');
    check(subscriptions.length === 4, 'Foreground event reopened locked typing');
  } finally {
    flushSync(() => renderer.unmount());
    host.remove();
  }
}

async function runSharedPinsActions() {
  const host = document.createElement('div');
  document.body.append(host);
  const renderer = createRoot(host);
  const opens = [], reads = [], changes = [], listing = [];
  const clears = new Set();
  const token = '4'.repeat(32);
  const messageId = 'c'.repeat(64);
  const reference = { messageId, direction:'incoming' };
  const selection = { peerId, token, messages:[reference] };
  const profile = getFriendsProfileAccess();
  const historyAccess = {
    list: () => { throw new Error('Shared pins opened an unrelated list'); },
    read: () => { throw new Error('Shared pins opened unscoped history'); },
    open: (...args) => deferred(opens, args),
    onClear(callback) { clears.add(callback); return () => clears.delete(callback); },
    readSharedPins: (...args) => deferred(reads, args),
    setSharedPin: (...args) => deferred(changes, args),
    listSharedPins: (...args) => deferred(listing, args),
    setBookmark: () => { throw new Error('Shared pin used private bookmarks'); },
  };
  function render(notificationTarget) {
    renderer.render(createElement(FriendsProfile, { ...profile, history:historyAccess, page:'friends',
      notificationTarget, onNotificationHandled() {}, onCreated() {} }));
  }
  const menuItem = text => [...document.querySelectorAll('[role=menuitem]')].find(item => item.textContent.trim() === text);
  const pinned = () => host.querySelector('.chat-message-pinned');
  function rowMenu() {
    [...host.querySelectorAll('.friends-conversations-messages li')].find(row => row.textContent.includes('Shared pin fixture text'))
      .dispatchEvent(new MouseEvent('contextmenu',
      { clientX:20, clientY:20, bubbles:true, cancelable:true }));
  }
  try {
    render({ peerId, messageId });
    const opening = await request(opens, 0, [peerId, null]);
    render();
    opening.resolve({ status:'ready', peerId, deliveryToken:token, canSharePins:true, nextCursor:'pin-history-page', outgoingHistory:true,
      items:[{ ...reference, text:'Shared pin fixture text', sequence:1, bookmarked:true }] });
    (await request(reads, 0, [selection])).resolve({ status:'ready', items:[{ ...reference, pinned:false }] });
    check(host.querySelector('.friends-message-bookmark.is-bookmarked'), 'Shared-pin projection changed a personal bookmark');
    await delay(50);
    rowMenu();
    (await until(() => menuItem('Закрепить для обоих'), 'Shared pin was not exposed to the message recipient')).click();
    (await request(changes, 0, [{ peerId, token, ...reference, pinned:true }])).resolve({ status:'queued' });
    (await request(reads, 1, [selection])).resolve({ status:'ready', items:[{ ...reference, pinned:true }] });
    await until(pinned, 'Local durable shared pin was not shown');
    const pinsButton = [...host.querySelectorAll('button')].find(button => button.textContent.trim() === 'Закреплённые сообщения');
    pinsButton.click();
    const listSelection = { peerId, token, cursor:null };
    const pinList = await request(listing, 0, [listSelection]);
    const opaque = 'd'.repeat(32);
    pinList.resolve({ status:'ready', items:[], nextCursor:opaque });
    const dialog = await until(() => host.querySelector('dialog[open][aria-label="Закреплённые сообщения"]'), 'Shared-pin list did not open');
    const more = await until(() => [...dialog.querySelectorAll('button')].find(button => button.textContent.trim() === 'Показать ещё'),
      'A sparse pin page omitted its exact next page');
    check(!dialog.textContent.includes('В этом диалоге пока нет закреплённых сообщений.'), 'The sparse scan produced a false empty state');
    more.click();
    const olderPin = { ...reference, direction:'outgoing', text:'Older shared pin outside loaded history' };
    (await request(listing, 1, [{ ...listSelection, cursor:opaque }])).resolve({ status:'ready', nextCursor:null, items:[olderPin] });
    await until(() => dialog.textContent.includes('Older shared pin outside loaded history'), 'The shared list lost an older pinned text');
    [...dialog.querySelectorAll('button')].find(button => button.textContent.trim() === 'Закрыть').click();
    await until(() => !dialog.isConnected && document.activeElement === pinsButton, 'Closing shared pins did not return focus');
    pinsButton.click();
    (await request(listing, 2, [listSelection])).resolve({ status:'ready', nextCursor:null, items:[olderPin] });
    const jump = await until(() => [...host.querySelectorAll('dialog[open] button')].find(button =>
      button.textContent.trim() === 'Открыть сообщение в истории'), 'An older shared pin did not offer navigation');
    jump.click();
    (await request(opens, 1, [peerId, 'pin-history-page'])).resolve({ status:'ready', peerId, nextCursor:null, outgoingHistory:true,
      items:[{ ...olderPin, sequence:null, sentAtMs:500, deliveryStatus:'device-delivered' }] });
    (await request(reads, 2, [{ ...selection, messages:[reference, { messageId, direction:'outgoing' }] }]))
      .resolve({ status:'ready', items:[{ ...reference, pinned:true }, { messageId, direction:'outgoing', pinned:true }] });
    await until(() => document.activeElement?.classList.contains('friends-outgoing-message') &&
      document.activeElement.textContent.includes(olderPin.text), 'Shared pin opened a same-ID incoming row or lost focus');
    rowMenu();
    (await until(() => menuItem('Открепить для обоих'), 'The shared unpin action was unavailable')).click();
    const pending = await request(changes, 1, [{ peerId, token, ...reference, pinned:false }]);
    for (const clear of clears) clear();
    pending.resolve({ status:'queued' });
    await delay(65);
    check(!pinned() && !host.textContent.includes('Shared pin fixture text') && reads.length === 3,
      'An old shared pin action refreshed a locked conversation');

    render({ peerId, messageId });
    const restored = await request(opens, 2, [peerId, null]);
    render();
    restored.resolve({ status:'ready', peerId, deliveryToken:token, canSharePins:true, nextCursor:'pin-after-clear-page',
      items:[{ ...reference, text:'Shared pin fixture text', sequence:1 }] });
    (await request(reads, 3, [selection])).resolve({ status:'ready', items:[{ ...reference, pinned:false }] });
    (await until(() => [...host.querySelectorAll('button')].find(button => button.textContent.trim() === 'Закреплённые сообщения'),
      'Shared pins could not be opened in a newly confirmed history view')).click();
    (await request(listing, 3, [listSelection])).resolve({ status:'ready', nextCursor:null, items:[olderPin] });
    const stale = await until(() => [...host.querySelectorAll('dialog[open] button')].find(button =>
      button.textContent.trim() === 'Открыть сообщение в истории' && !button.disabled), 'Missing live shared-pin row');
    for (const clear of [...clears]) clear();
    stale.click();
    await until(() => !host.querySelector('dialog[open]'), 'Protective clear did not close the shared-pin list');
    check(opens.length === 3, 'A retired shared-pin row requested protected history after clear');
  } finally {
    flushSync(() => renderer.unmount());
    host.remove();
  }
}

async function runFriendsVoiceActions() {
  const host = document.createElement('div');
  document.body.append(host);
  const renderer = createRoot(host);
  const oldDesktop = window.desktop;
  const restores = [];
  function override(target, name, value) {
    const original = Object.getOwnPropertyDescriptor(target, name);
    Object.defineProperty(target, name, { configurable:true, value });
    restores.push(() => original ? Object.defineProperty(target, name, original) : delete target[name]);
  }
  const opens = [], reads = [], queues = [], clears = new Set(), urls = [], revoked = [];
  const recorded = [0x1a, 0x45, 0xdf, 0xa3];
  const attachmentToken = '2'.repeat(32);
  const messageId = 'c'.repeat(64);
  const draft = 'A text draft beside the voice message';
  let trackCount = 0, stopped = 0, recordingBytes = new Uint8Array(recorded), openedByClick = 0;
  override(navigator.mediaDevices, 'getUserMedia', async options => {
    check(options.audio === true, 'Voice recording requested media beyond its audio contract');
    trackCount++;
    return { getTracks: () => [{ stop() { stopped++; } }] };
  });
  override(window, 'MediaRecorder', class {
    static isTypeSupported(type) { return type.startsWith('audio/webm'); }
    state = 'inactive';
    start() { this.state = 'recording'; }
    stop() {
      if (this.state !== 'recording') return;
      this.state = 'inactive';
      queueMicrotask(() => {
        this.ondataavailable({ data:new Blob([recordingBytes]) });
        this.onstop();
      });
    }
  });
  override(window, 'AudioContext', class {
    state = 'running';
    async resume() {}
    async close() { this.state = 'closed'; }
    createAnalyser() { return { fftSize:0, getByteTimeDomainData: data => data.fill(128) }; }
    createMediaStreamSource() { return { connect() {} }; }
    createMediaElementSource() { return { connect() {}, disconnect() {} }; }
    createGain() { return { gain:{ value:0 }, connect() {}, disconnect() {} }; }
  });
  override(HTMLMediaElement.prototype, 'play', async function() { openedByClick++; });
  const realCreate = URL.createObjectURL.bind(URL);
  const realRevoke = URL.revokeObjectURL.bind(URL);
  override(URL, 'createObjectURL', blob => {
    const url = realCreate(blob);
    urls.push({ type:blob.type, url });
    return url;
  });
  override(URL, 'revokeObjectURL', url => { revoked.push(url); realRevoke(url); });
  window.desktop = { ...oldDesktop, queueFriendsVoice: input => {
    const { bytes, ...scope } = input;
    return deferred(queues, [{ ...scope, bytes:[...bytes] }]);
  } };
  const onClear = callback => { clears.add(callback); return () => clears.delete(callback); };
  const props = {
    list: () => { throw Error('Unexpected voice list'); },
    read: () => { throw Error('Unexpected voice history read'); },
    open: (...args) => deferred(opens, args),
    previewAttachment: (...args) => deferred(reads, args),
    async saveDraft() { throw Error('Voice queue touched the text draft'); },
    runConversationOperation: operation => operation(),
    onClear,
  };
  const voice = { name:'voice.webm', mediaType:'audio/webm', bytes:recorded.length, kind:'voice' };
  const page = { status:'ready', peerId, attachmentToken, draftToken:'3'.repeat(32), draft, nextCursor:null,
    items:[
      { messageId, text:voice.name, sequence:1, attachment:voice },
      { messageId:'d'.repeat(64), text:'voice.mp4', sequence:2, attachment:{ ...voice, name:'voice.mp4' } },
      { messageId:'e'.repeat(64), text:'other.webm', sequence:3, attachment:{ ...voice, name:'other.webm', kind:'file' } },
    ],
  };
  const rec = () => [...host.querySelectorAll('button')].find(button => button.textContent.trim() === 'Записать голосовое');
  const mic = () => host.querySelector('.voice-composer .voice-stop:not([disabled])');
  const send = () => host.querySelector('.voice-composer .voice-send:not([disabled])');
  const draftText = () => host.querySelector('.friends-draft-editor textarea')?.value;
  const render = notificationTarget => renderer.render(createElement(FriendsConversations, { ...props, notificationTarget }));
  try {
    render({ peerId, messageId });
    const opening = await request(opens, 0, [peerId, null]);
    render();
    opening.resolve(page);
    await until(rec, 'Verified attachment token did not offer recording');
    check(trackCount === 0 && reads.length === 0 && host.querySelectorAll('.friends-attachment .voice-player').length === 1,
      'Voice recording/playback started early or an incompatible MIME/suffix/kind got a player');
    rec().click();
    await until(mic, 'Explicit recording did not start the audio recorder');
    send().click();
    const queued = await request(queues, 0, [{ peerId, token:attachmentToken, mediaType:'audio/webm', bytes:recorded }]);
    check(draftText() === draft, 'Recording or queueing cleared the text draft');
    queued.resolve({ status:'queued' });
    (await request(opens, 1, [peerId, null])).resolve(page);
    await until(() => rec() && !host.querySelector('.voice-composer'), 'Successful queue retained the recording');
    check(draftText() === draft && stopped > 0, 'Queued voice overwrote the parked draft or retained a microphone');

    recordingBytes = new Uint8Array(1900001);
    rec().click();
    await until(mic, 'Second explicit recording did not start');
    send().click();
    await until(() => [...host.querySelectorAll('.friends-draft-editor > [role=alert]')].some(alert =>
      alert.textContent === 'Не удалось добавить сообщение в очередь.'),
      'The oversized recording did not fail before the attachment queue');
    check(queues.length === 1, 'An oversized voice recording entered the queue');
    host.querySelector('.voice-composer [aria-label="Удалить запись"]').click();

    const play = () => host.querySelector('.friends-attachment .voice-play:not([disabled])');
    (await until(play, 'Missing explicit audio play control')).click();
    const malformed = new Uint8Array(recorded);
    (await request(reads, 0, [{ peerId, messageId }])).resolve({ status:'ready', mediaType:'audio/webm', bytes:malformed.buffer });
    await until(() => host.querySelector('.friends-attachment .voice-player [role=alert]'), 'Audio with missing voice kind was accepted');
    check(openedByClick === 0 && malformed.every(byte => byte === 0), 'Unsupported audio played or kept its buffer');
    (await until(play, 'Missing retry after rejected audio')).click();
    const good = new Uint8Array(recorded);
    (await request(reads, 1, [{ peerId, messageId }])).resolve({ status:'ready', kind:'voice', mediaType:'audio/webm', bytes:good.buffer });
    await until(() => openedByClick === 1, 'Explicit authenticated audio preview did not reach VoicePlayer');
    const audioUrl = urls.at(-1).url;
    check(good.every(byte => byte === 0) && !revoked.includes(audioUrl), 'Playback did not relinquish the preview buffer');

    const beforeBlur = stopped;
    recordingBytes = new Uint8Array(recorded);
    rec().click();
    await until(mic, 'Pending microphone did not start for blur check');
    window.dispatchEvent(new Event('blur'));
    await until(() => stopped > beforeBlur && !host.querySelector('.voice-composer') && revoked.includes(audioUrl),
      'Blur retained a microphone or plaintext playback URL');
    check(queues.length === 1 && reads.length === 2, 'Blur performed a new media operation');

    render({ peerId:secondPeer, messageId });
    const switched = await request(opens, 2, [secondPeer, null]);
    render();
    switched.resolve({ ...page, peerId:secondPeer });
    (await until(play, 'Switched peer did not offer authorized playback')).click();
    const late = await request(reads, 2, [{ peerId:secondPeer, messageId }]);
    const lateBytes = new Uint8Array(recorded);
    const beforeLock = urls.length;
    for (const clear of [...clears]) clear();
    late.resolve({ status:'ready', kind:'voice', mediaType:'audio/webm', bytes:lateBytes.buffer });
    await until(() => !host.querySelector('.friends-attachment') && lateBytes.every(byte => byte === 0),
      'Lock retained or failed to clear an in-flight voice preview');
    check(urls.length === beforeLock && openedByClick === 1, 'A late preview created a playback URL after lock');
  } finally {
    flushSync(() => renderer.unmount());
    window.desktop = oldDesktop;
    for (const restore of restores.reverse()) restore();
    host.remove();
  }
}

async function runFriendsVideoActions() {
  const host = document.createElement('div');
  document.body.append(host);
  const renderer = createRoot(host);
  const restores = [];
  function override(target, name, value) {
    const original = Object.getOwnPropertyDescriptor(target, name);
    Object.defineProperty(target, name, { configurable:true, value });
    restores.push(() => original ? Object.defineProperty(target, name, original) : delete target[name]);
  }
  const opens = [], reads = [], posters = [], saves = [], urls = [], revoked = [], played = [], cleared = [];
  const clears = new Set();
  const bytes = [0, 0, 0, 20, 102, 116, 121, 112];
  const messageId = 'c'.repeat(64);
  const mp4 = { name:'Local movie.mp4', mediaType:'video/mp4', bytes:bytes.length, kind:'video' };
  const webm = { ...mp4, name:'Sent movie.webm', mediaType:'video/webm' };
  const photo = { name:'Protected photo.png', mediaType:'image/png', bytes:3 * 1024 * 1024, kind:'file' };
  const message = (id, attachment, fields) => ({ messageId:id.repeat(64), text:attachment.name,
    sequence:5, attachment, ...fields });
  const page = { status:'ready', peerId, nextCursor:null, items:[
    message('c', mp4),
    message('c', webm, { direction:'outgoing', sequence:null, sentAtMs:5 }),
    message('d', { ...mp4, name:'Remote.mp4' }, { attachmentDownload:'remote' }),
    message('e', { ...mp4, name:'Wrong suffix.webm' }),
    message('f', { ...mp4, name:'Not a video.mp4', kind:'file' }),
    message('a', { ...mp4, name:'Too large.mp4', bytes:50 * 1024 * 1024 + 1 }),
    message('b', photo, { sequence:6 }),
  ] };
  const props = {
    list: () => { throw Error('Video opened an unrelated list'); },
    read: () => { throw Error('Video opened unrelated history'); },
    open: (...args) => deferred(opens, args),
    previewAttachment: (...args) => {
      if (!args[0]?.thumbnail) return deferred(reads, args);
      posters.push(args[0]);
      const bytes = Uint8Array.from(atob('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII='), char => char.charCodeAt(0));
      return Promise.resolve({ status:'ready', mediaType:'image/png', bytes:bytes.buffer });
    },
    saveAttachment: (...args) => deferred(saves, args),
    runConversationOperation: operation => operation(),
    onClear(callback) { clears.add(callback); return () => clears.delete(callback); },
  };
  override(window, 'AudioContext', class {
    async resume() {}
    async close() {}
    createMediaElementSource() { return { connect() {}, disconnect() {} }; }
    createGain() { return { gain:{ value:0 }, connect() {}, disconnect() {} }; }
  });
  override(HTMLMediaElement.prototype, 'play', async function() { played.push(this.getAttribute('src')); });
  override(HTMLMediaElement.prototype, 'pause', function() {});
  override(HTMLMediaElement.prototype, 'load', function() { cleared.push(this.hasAttribute('src')); });
  const realCreate = URL.createObjectURL.bind(URL);
  const realRevoke = URL.revokeObjectURL.bind(URL);
  override(URL, 'createObjectURL', blob => {
    const url = realCreate(blob);
    urls.push({ type:blob.type, url });
    return url;
  });
  override(URL, 'revokeObjectURL', url => { revoked.push(url); realRevoke(url); });
  const render = notificationTarget => renderer.render(createElement(FriendsConversations, { ...props, notificationTarget }));
  const dialog = () => document.querySelector('dialog.video-dialog[open]');
  const row = name => [...host.querySelectorAll('.friends-attachment')].find(item => item.querySelector('bdi').textContent === name);
  const viewButton = name => row(name)?.querySelector('button[aria-haspopup="dialog"]');
  const close = () => dialog().querySelector('button[aria-label="Закрыть"]').click();
  try {
    render({ peerId, messageId });
    const opening = await request(opens, 0, [peerId, null]);
    render();
    opening.resolve(page);
    const trigger = await until(() => viewButton(mp4.name), 'Available MP4 did not offer video');
    check(viewButton(webm.name) && viewButton(photo.name) && !viewButton('Remote.mp4') && !viewButton('Wrong suffix.webm') &&
      !viewButton('Not a video.mp4') && !viewButton('Too large.mp4') && reads.length === 0 && !dialog(),
      'Video read ran before explicit open or offered an invalid local asset');
    await until(() => row(mp4.name)?.querySelector('.friends-attachment-thumbnail')?.naturalWidth === 1 &&
      row(webm.name)?.querySelector('.friends-attachment-thumbnail')?.naturalWidth === 1,
    'Local MP4 and WebM did not show their authorized posters');
    check(posters.length === 2 && posters.every(item => item.peerId === peerId && item.messageId === messageId) &&
      posters.some(item => item.direction === 'outgoing') && reads.length === 0 && urls.length === 0,
    'Automatic posters fetched a remote or invalid original or mixed directions');
    trigger.click();
    const incoming = await request(reads, 0, [{ peerId, messageId }]);
    const good = new Uint8Array(bytes);
    incoming.resolve({ status:'ready', kind:'video', mediaType:'video/mp4', bytes:good.buffer });
    await until(() => played.length === 1 && dialog()?.querySelector('video').getAttribute('src') === played[0],
      'Authorized local MP4 did not reach the shared viewer');
    check(urls.length === 1 && urls[0].type === 'video/mp4' && good.every(byte => byte === 0) && reads.length === 1 &&
      !dialog().querySelector('[download]') && dialog().querySelector('.video-counter').textContent.endsWith('/ 3'),
    'Video retained bytes, prefetched a neighbor or exposed an unintended download');
    dialog().querySelector('button[aria-label="Скачать оригинал"]').click();
    (await request(saves, 0, [{ peerId, messageId }])).resolve({ status:'cancelled' });
    await until(() => !dialog().querySelector('button[aria-label="Скачать оригинал"]').disabled, 'Native video save did not settle');
    const media = dialog().querySelector('video');
    close();
    await until(() => !dialog() && document.activeElement === trigger && revoked.includes(urls[0].url),
      'Closing video retained its object URL or failed to restore trigger focus');
    check(!media.hasAttribute('src') && cleared.includes(false), 'Closing did not release the media element source');

    viewButton(webm.name).click();
    const outgoing = await request(reads, 1, [{ peerId, messageId, direction:'outgoing' }]);
    const mismatch = new Uint8Array(bytes);
    outgoing.resolve({ status:'ready', kind:'video', mediaType:'video/mp4', bytes:mismatch.buffer });
    await until(() => dialog()?.querySelector('[role=alert]') && mismatch.every(byte => byte === 0),
      'Mismatched WebM response played or retained its bytes');
    check(!dialog().querySelector('[download], button[aria-label="Скачать оригинал"]') && urls.length === 1 && played.length === 1,
      'Outgoing video exposed unapproved save or played a mismatched reply');
    close();
    await until(() => !dialog(), 'Outgoing video did not close');

    viewButton(webm.name).click();
    const webmResult = await request(reads, 2, [{ peerId, messageId, direction:'outgoing' }]);
    const webmBytes = new Uint8Array(bytes);
    webmResult.resolve({ status:'ready', kind:'video', mediaType:'video/webm', bytes:webmBytes.buffer });
    await until(() => played.length === 2, 'Authorized outgoing WebM did not play');
    const outgoingMedia = dialog().querySelector('video');
    window.dispatchEvent(new Event('blur'));
    await until(() => !dialog() && revoked.includes(urls[1].url) && !outgoingMedia.hasAttribute('src'),
      'Blur retained a video source or failed to revoke its URL');
    check(document.activeElement !== trigger && !host.querySelector('.friends-attachment'), 'Blur restored stale video focus or history');

    render({ peerId:secondPeer, messageId });
    const switched = await request(opens, 1, [secondPeer, null]);
    render();
    switched.resolve({ ...page, peerId:secondPeer });
    (await until(() => viewButton(mp4.name), 'New peer video did not become available')).click();
    const late = await request(reads, 3, [{ peerId:secondPeer, messageId }]);
    for (const clear of [...clears]) clear();
    const lateBytes = new Uint8Array(bytes);
    late.resolve({ status:'ready', kind:'video', mediaType:'video/mp4', bytes:lateBytes.buffer });
    await until(() => !dialog() && lateBytes.every(byte => byte === 0), 'Lock left a pending video or its source bytes');
    check(urls.length === 2 && played.length === 2 && reads.length === 4 && saves.length === 1,
      'A stale video reply reopened playback, fetched a neighbor, or issued a native save');

    render({ peerId, messageId });
    const galleryOpen = await request(opens, 2, [peerId, null]);
    render();
    galleryOpen.resolve(page);
    const photoTrigger = await until(() => viewButton(photo.name), 'Protected photo did not join the gallery');
    check(reads.length === 4, 'Opening history prefetched a gallery item');
    photoTrigger.click();
    const photoRead = await request(reads, 4, [{ peerId, messageId:'b'.repeat(64) }]);
    const png = Uint8Array.from(atob('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/r9sAAAAASUVORK5CYII='), char => char.charCodeAt(0));
    photoRead.resolve({ status:'ready', mediaType:'image/png', bytes:png.buffer });
    const image = await until(() => dialog()?.querySelector('img.photo-viewer-image[src]'), 'Authorized photo did not reach the gallery');
    check(png.every(byte => byte === 0) && reads.length === 5 && !dialog().querySelector('[download], button[aria-label="Копировать изображение"]'),
      'Paw photo retained bytes, prefetched a neighbor or exposed browser copy/download');
    const previous = dialog().querySelector('.video-previous:not(:disabled)') || dialog().querySelector('.video-next:not(:disabled)');
    check(previous, 'Gallery did not expose an accessible neighboring item');
    previous.click();
    check(!image.hasAttribute('src') && revoked.includes(urls[2].url), 'Navigation retained the prior protected image');
    const moved = await until(() => reads[5], 'Explicit gallery navigation did not read an item');
    const selected = moved.args[0];
    check(selected.peerId === peerId && selected.messageId === messageId, 'Gallery handed off an unlisted or remote attachment');
    const movedBytes = new Uint8Array(bytes);
    moved.resolve({ status:'ready', kind:'video', mediaType:selected.direction === 'outgoing' ? 'video/webm' : 'video/mp4', bytes:movedBytes.buffer });
    await until(() => played.length === 3 && movedBytes.every(byte => byte === 0), 'Explicit gallery navigation did not reach the exact local video');
    close();
    await until(() => !dialog() && document.activeElement === photoTrigger && revoked.includes(urls[3].url),
      'Gallery close retained its video or lost the original photo trigger');
  } finally {
    flushSync(() => renderer.unmount());
    for (const restore of restores.reverse()) restore();
    host.remove();
  }
}

async function runFriendsAttachmentGroupUnreadBoundary() {
  const host = document.body.appendChild(document.createElement('div'));
  const renderer = createRoot(host);
  const opens = [];
  const firstId = 'c'.repeat(64), secondId = 'd'.repeat(64), textId = 'e'.repeat(64);
  const groupId = 'f'.repeat(64);
  const caption = 'Caption on the newly received first index';
  const image = (messageId, name, sequence, index, extra) => ({ messageId, sequence, text:name,
    attachment:{ name, bytes:64, kind:'image', mediaType:'image/png' },
    attachmentGroup:{ groupId, index, count:2, ...extra } });
  const props = { list: () => { throw Error('Unhandled grouped unread list'); },
    read: () => { throw Error('Unhandled grouped unread history'); }, open:(...args) => deferred(opens, args),
    runConversationOperation: operation => operation(), onClear: () => () => {} };
  const timeline = () => host.querySelector('ol.friends-conversations-messages');
  try {
    renderer.render(createElement(FriendsConversations, { ...props, notificationTarget:{ peerId, messageId:firstId } }));
    const opening = await request(opens, 0, [peerId, null]);
    renderer.render(createElement(FriendsConversations, props));
    opening.resolve({ status:'ready', peerId, nextCursor:null, unreadFrom:3, items:[
      image(firstId, 'Unread first index.png', 3, 0, { caption }),
      { messageId:textId, sequence:2, text:'Read text between gallery members' },
      image(secondId, 'Read second index.png', 1, 1),
    ] });
    const boundary = await until(() => host.querySelector('.friends-conversations-unread'), 'Spanning gallery lost the unread divider');
    const rows = [...timeline().children];
    check(rows.length === 4 && rows[2] === boundary && rows[0].classList.contains('friends-attachment-group') &&
      rows[3].classList.contains('friends-attachment-group'), 'The divider was not a chronological timeline row');
    check(rows[0].querySelector('li').id.endsWith('incoming:' + secondId) &&
      rows[1].id.endsWith('incoming:' + textId) && rows[1].textContent.includes('Read text between gallery members') &&
      rows[3].querySelector('li').id.endsWith('incoming:' + firstId),
    'Coalescing moved read text or the unread gallery member to the wrong side of the divider');
    check(!rows[0].textContent.includes(caption) && rows[3].textContent.includes(caption) && timeline().textContent.split(caption).length === 2,
      'Splitting the displayed gallery duplicated or misplaced its caption');
  } finally {
    flushSync(() => renderer.unmount());
    host.remove();
  }
}

async function runFriendsAttachmentGroupHistory() {
  const host = document.body.appendChild(document.createElement('div'));
  const renderer = createRoot(host);
  const opens = [], previews = [], downloads = [];
  const photoId = 'c'.repeat(64), remoteId = 'd'.repeat(64), sentId = 'e'.repeat(64);
  const groupId = 'f'.repeat(64), conflictId = '8'.repeat(64);
  const caption = 'One protected gallery caption';
  const metadata = (index, extra) => ({ groupId, index, count:3, ...extra });
  const image = (messageId, name, sequence, attachmentGroup, extra) => ({ messageId, sequence, text:name,
    attachment:{ name, bytes:64, kind:'image', mediaType:'image/png' }, attachmentGroup, ...extra });
  const items = [
    image(photoId, 'First gallery image.png', 8, metadata(0, { caption })),
    { messageId:'9'.repeat(64), sequence:7, text:'Independent timeline row' },
    image(remoteId, 'Third gallery image.png', 6, metadata(2), { attachmentDownload:'remote', attachmentExpiresAtMs:Date.now()+60_000,
      attachmentThumbnailAvailable:true }),
    image(sentId, 'Other direction.png', null, metadata(1), { direction:'outgoing', sentAtMs:5, deliveryStatus:'device-delivered' }),
    image('1'.repeat(64), 'Conflicting file A.png', 4, { groupId:conflictId, index:0, count:2, caption:'Unverified group caption' }),
    image('2'.repeat(64), 'Conflicting file B.png', 3, { groupId:conflictId, index:0, count:2 }),
  ];
  const props = { list: () => { throw Error('Gallery opened an unrelated list'); },
    read: () => { throw Error('Gallery opened unrelated history'); }, open:(...args) => deferred(opens, args),
    previewAttachment:(...args) => deferred(previews, args), downloadAttachment:(...args) => deferred(downloads, args),
    runConversationOperation: operation => operation(), onClear: () => () => {} };
  const groups = () => [...host.querySelectorAll('.friends-attachment-group')];
  const render = notificationTarget => renderer.render(createElement(FriendsConversations, { ...props, notificationTarget }));
  try {
    render({ peerId, messageId:photoId });
    const opening = await request(opens, 0, [peerId, null]);
    render();
    opening.resolve({ status:'ready', peerId, items, nextCursor:null, unreadFrom:6 });
    await until(() => groups().length === 2, 'The same gallery ID in opposite directions did not create separate containers');
    const incoming = groups().find(group => group.textContent.includes(caption));
    const outgoing = groups().find(group => group.textContent.includes('Other direction.png'));
    const rows = [...incoming.querySelector('ol').children];
    check(rows.length === 2 && rows[0].id.endsWith('incoming:' + photoId) && rows[1].id.endsWith('incoming:' + remoteId),
      'A partial gallery lost exact file anchors or did not use declared order');
    check(incoming.textContent.split(caption).length === 2 && incoming.previousElementSibling?.classList.contains('friends-conversations-unread') &&
      outgoing.querySelector('li.friends-outgoing-message [aria-label="Доставлено"]'),
    'Grouping changed the caption, unread boundary or per-file receipt');
    check(host.textContent.includes('Independent timeline row') && !incoming.textContent.includes('Independent timeline row') &&
      !incoming.textContent.includes('Other direction.png') && !host.textContent.includes('Unverified group caption') &&
      host.textContent.includes('Conflicting file A.png') && host.textContent.includes('Conflicting file B.png'),
    'Grouping consumed an independent row, a conflicting row or another direction');
    const galleryBytes = Uint8Array.fromBase64('${jpeg.toString("base64")}');
    (await request(previews, 0, [{ peerId, messageId:remoteId, thumbnail:true }]))
      .resolve({ status:'ready', mediaType:'image/jpeg', bytes:galleryBytes.buffer });
    await until(() => rows[1].querySelector('.friends-attachment-thumbnail')?.naturalWidth === 8 &&
      galleryBytes.every(byte => byte === 0), 'The addressed gallery thumbnail did not render on its own member');
    check(previews.length === 1 && downloads.length === 0 && !rows[0].querySelector('.friends-attachment-thumbnail'),
      'Gallery thumbnails requested an original or a legacy member');

    [...rows[1].querySelectorAll('button')].find(button => button.textContent === 'Загрузить файл').click();
    (await request(downloads, 0, [{ peerId, messageId:remoteId }])).resolve({ status:'queued' });
    await until(() => incoming.textContent.includes('Файл в очереди на загрузку.'), 'The remote member action lost its own state');
    rows[0].querySelector('button[aria-haspopup="dialog"]').click();
    const explicitPhoto = await request(previews, 1, [{ peerId, messageId:photoId }]);
    explicitPhoto.resolve({ status:'unavailable' });
    const viewer = await until(() => document.querySelector('dialog.video-dialog[open]'), 'Group file did not open its viewer');
    check(!viewer.querySelector('.video-counter, .video-next, .video-previous') && previews.length === 2,
      'Group viewer included an unrelated local file or prefetched a neighbor');
    viewer.querySelector('button[aria-label="Закрыть"]').click();
    await until(() => !document.querySelector('dialog.video-dialog[open]'), 'Group viewer did not close');
  } finally {
    flushSync(() => renderer.unmount());
    host.remove();
  }
}

async function runFriendsPreviewOnlyHistory() {
  const host = document.body.appendChild(document.createElement('div'));
  const renderer = createRoot(host);
  const opens = [], previews = [], downloads = [], saves = [];
  const messageId = '7'.repeat(64);
  const props = { list: () => { throw Error('Preview-only history opened a list'); },
    read: () => { throw Error('Preview-only history opened another page'); },
    open:(...args) => deferred(opens, args), previewAttachment:(...args) => deferred(previews, args),
    downloadAttachment:(...args) => deferred(downloads, args),
    saveAttachment:(...args) => deferred(saves, args),
    runConversationOperation: operation => operation(), onClear: () => () => {} };
  try {
    renderer.render(createElement(FriendsConversations, { ...props, notificationTarget: { peerId, messageId } }));
    const opening = await request(opens, 0, [peerId, null]);
    renderer.render(createElement(FriendsConversations, props));
    opening.resolve({ status:'ready', peerId, nextCursor:null, items:[{
      messageId, direction:'incoming', sequence:null, historyImported:true,
      text:'Imported preview.jpg', attachment:{ name:'Imported preview.jpg', bytes:4096,
        kind:'image', mediaType:'image/jpeg' }, attachmentPreviewOnly:true,
      attachmentThumbnailAvailable:true,
    }] });
    const row = await until(() => host.querySelector('.friends-attachment'), 'Preview-only historical card did not render');
    check(row.textContent.includes('Только миниатюра') &&
      ![...row.querySelectorAll('button')].some(button => /Загрузить файл|Сохранить|Просмотр изображения|Запросить копию/.test(button.textContent)),
    'Preview-only history offered original-file actions or omitted its status');
    const bytes = Uint8Array.fromBase64('${jpeg.toString("base64")}');
    (await request(previews, 0, [{ peerId, messageId, thumbnail:true }]))
      .resolve({ status:'ready', mediaType:'image/jpeg', bytes:bytes.buffer });
    await until(() => row.querySelector('.friends-attachment-thumbnail')?.naturalWidth === 8 &&
      bytes.every(byte => byte === 0), 'Imported preview-only JPEG did not display through the protected thumbnail path');
    check(downloads.length === 0 && saves.length === 0, 'Showing the imported JPEG requested original bytes');
  } finally {
    flushSync(() => renderer.unmount());
    host.remove();
  }
}

async function runFriendsQueuedDraftConfirmation() {
  const host = document.body.appendChild(document.createElement('div'));
  const renderer = createRoot(host);
  const restored = [];
  const message = messageId => ({ messageId, direction:'outgoing', sequence:null, text:'Waiting text',
    sentAtMs:10, deliveryStatus:'queued', waitingForDevices:true, canRestoreDraft:true });
  const show = (messageId, available = true) => flushSync(() => renderer.render(createElement(FriendsDeliveryDialog, {
    key:messageId, message:message(messageId), peer:'Friend', onClose:() => {},
    onRestoreDraft:available ? () => restored.push(messageId) : undefined,
  })));
  const action = label => [...document.querySelectorAll('dialog[open] button')]
    .find(button => button.textContent.trim() === label);
  try {
    show('a'.repeat(64));
    action('Вернуть в черновик').click();
    await until(() => action('Подтвердить возврат'), 'Waiting text did not request confirmation');
    check(restored.length === 0, 'Waiting text returned without confirmation');
    show('b'.repeat(64));
    check(action('Вернуть в черновик') && !action('Подтвердить возврат'),
      'A pending confirmation carried over to a different message');
    action('Вернуть в черновик').click();
    await until(() => action('Подтвердить возврат'), 'A different message did not request its own confirmation');
    check(restored.length === 0, 'A different message reused the earlier confirmation');
    show('b'.repeat(64), false);
    await until(() => !action('Подтвердить возврат'), 'Unavailable action kept its confirmation');
    show('b'.repeat(64));
    check(action('Вернуть в черновик') && !action('Подтвердить возврат'),
      'A lost and restored capability reused the earlier confirmation');
    action('Вернуть в черновик').click();
    await until(() => action('Подтвердить возврат'), 'Restored capability did not request fresh confirmation');
    action('Подтвердить возврат').click();
    check(restored.length === 1 && restored[0] === 'b'.repeat(64), 'Only the newly confirmed message may be restored');
  } finally {
    flushSync(() => renderer.unmount());
    host.remove();
  }
}

async function runFriendsTransientSending() {
  const host = document.body.appendChild(document.createElement('div'));
  const renderer = createRoot(host);
  const opens = [], reads = [];
  const originalTimeout = window.setTimeout;
  window.setTimeout = (callback, ms, ...args) => originalTimeout(callback, ms === 3000 ? 35 : ms, ...args);
  const token = '3'.repeat(32), messageId = 'c'.repeat(64);
  const fact = { messageId, deliveryStatus:'queued' };
  const props = { list:() => { throw Error('Sending status reopened the list'); },
    read:() => { throw Error('Sending status opened local history'); }, open:(...args) => deferred(opens,args),
    readDelivery:(...args) => deferred(reads,args), onClear: () => () => {}, runConversationOperation: operation => operation() };
  const render = notificationTarget => renderer.render(createElement(FriendsConversations, { ...props, notificationTarget }));
  const indicator = () => host.querySelector('button.friends-delivery-indicator');
  const currentStep = () => document.querySelector('dialog[open][aria-label="Статус сообщения"] [aria-current="step"]');
  try {
    render({ peerId, messageId });
    const opening = await request(opens, 0, [peerId, null]);
    render();
    opening.resolve({ status:'ready', peerId, deliveryToken:token, nextCursor:null, items:[
      { ...fact, direction:'outgoing', sentAtMs:10, sequence:null, text:'Sending handoff fixture' },
    ] });
    await until(() => indicator()?.getAttribute('aria-label') === 'В очереди', 'A saved row should start queued');
    const exactIndicator = indicator();
    exactIndicator.click();
    (await request(reads, 0, [peerId, token, [messageId]])).resolve({ status:'ready', items:[{ ...fact, sending:true }] });
    await until(() => currentStep()?.dataset.deliveryStatus === 'sending' && indicator()?.getAttribute('aria-label') === 'Отправляется',
      'The automatic attempt did not show Sending on the row and dialog');
    check(document.querySelectorAll('dialog[open][aria-label="Статус сообщения"] .friends-delivery-steps > li').length === 4,
      'Transient sending added an extra delivery step');
    (await request(reads, 1, [peerId, token, [messageId]])).resolve({ status:'ready', items:[fact] });
    await until(() => currentStep()?.dataset.deliveryStatus === 'queued', 'A failed attempt did not return to queued');
    (await request(reads, 2, [peerId, token, [messageId]])).resolve({ status:'ready', items:[{ ...fact, sending:true }] });
    await until(() => currentStep()?.dataset.deliveryStatus === 'sending', 'A new attempt did not show Sending');
    (await request(reads, 3, [peerId, token, [messageId]])).resolve({ status:'unavailable' });
    await until(() => currentStep()?.dataset.deliveryStatus === 'queued', 'Unavailable status left Sending visible');
    (await request(reads, 4, [peerId, token, [messageId]])).resolve({ status:'ready', items:[
      { ...fact, deliveryStatus:'relay-accepted', sending:true },
    ] });
    await until(() => currentStep()?.dataset.deliveryStatus === 'relay-accepted', 'A late activity indicator hid the Relay acceptance');
    check(indicator() === exactIndicator && opens.length === 1, 'Sending replaced the indicator or reopened the conversation');
  } finally {
    flushSync(() => renderer.unmount());
    window.setTimeout = originalTimeout;
    host.remove();
  }
}

async function runFriendsTextRetryReadiness() {
  const host = document.body.appendChild(document.createElement('div'));
  const renderer = createRoot(host);
  const opens = [], reads = [], retries = [];
  const activity = new Set();
  const originalTimeout = window.setTimeout;
  window.setTimeout = (callback, ms, ...args) => originalTimeout(callback, ms === 3000 ? 35 : ms, ...args);
  const token = '2'.repeat(32), messageId = 'a'.repeat(64);
  const fact = { messageId, deliveryStatus:'expired', canRetryText:true };
  const props = { list:() => { throw Error('Text retry opened an unrelated list'); },
    read:() => { throw Error('Text retry opened unrelated history'); }, open:(...args) => deferred(opens,args),
    readDelivery:(...args) => deferred(reads,args), retryText:(...args) => deferred(retries,args),
    onActivity(callback) { activity.add(callback); return () => activity.delete(callback); },
    onClear: () => () => {}, runConversationOperation: operation => operation() };
  const render = notificationTarget => renderer.render(createElement(FriendsConversations, { ...props, notificationTarget }));
  const retry = () => [...host.querySelectorAll('button')].find(button => button.textContent.trim() === 'Повторить отправку');
  const disabled = () => retry()?.getAttribute('aria-disabled') === 'true';
  try {
    render({ peerId, messageId });
    const opening = await request(opens, 0, [peerId, null]);
    render();
    opening.resolve({ status:'ready', peerId, deliveryToken:token, nextCursor:null, items:[
      { ...fact, direction:'outgoing', sentAtMs:10, sequence:null, text:'Retry after route recovery' },
    ] });
    await until(disabled, 'Text retry enabled before route readiness was known');
    retry().click();
    for (const update of activity) update();
    (await request(reads, 0, [peerId, token, [messageId]])).resolve({ status:'busy' });
    (await request(reads, 1, [peerId, token, [messageId]])).resolve({ status:'ready', items:[fact], retryRoutesReady:false });
    for (const [index, ready] of [true, false, true].entries()) {
      (await request(reads, index + 2, [peerId, token, [messageId]])).resolve({ status:'ready', items:[fact], retryRoutesReady:ready });
      await until(() => retry() && disabled() === !ready, 'Text retry did not follow the latest route readiness');
    }
    check(retries.length === 0 && opens.length === 1, 'Route readiness handed off text or reopened the conversation');
    retry().click();
    (await request(retries, 0, [{ peerId, messageId, token }])).resolve({ status:'unavailable' });
  } finally {
    flushSync(() => renderer.unmount());
    window.setTimeout = originalTimeout;
    host.remove();
  }
}

async function runFriendsGalleryDeliveryStatus() {
  const host = document.body.appendChild(document.createElement('div'));
  const renderer = createRoot(host);
  const opens = [], reads = [], retries = [];
  const activity = new Set();
  const deliveryToken = '2'.repeat(32), attachmentToken = '3'.repeat(32);
  const first = 'a'.repeat(64), second = 'b'.repeat(64), third = 'c'.repeat(64), incoming = 'd'.repeat(64);
  const groupId = 'e'.repeat(64);
  const template = (messageId, index, deliveryStatus) => {
    const name = 'Gallery member ' + index + '.png';
    return { messageId, sequence:null, text:name, direction:'outgoing', sentAtMs:10 + index,
      attachment:{ name, bytes:64, kind:'image', mediaType:'image/png' }, attachmentGroup:{ groupId, index, count:3 },
      deliveryStatus, galleryDelivery:'waiting' };
  };
  const props = { list:() => { throw Error('Gallery status opened an unrelated list'); },
    read:() => { throw Error('Gallery status opened unrelated history'); }, open:(...args) => deferred(opens,args),
    readDelivery:(...args) => deferred(reads,args), retryAttachment:(...args) => deferred(retries,args),
    onActivity(callback) { activity.add(callback); return () => activity.delete(callback); },
    onClear: () => () => {}, runConversationOperation: operation => operation() };
  const render = notificationTarget => renderer.render(createElement(FriendsConversations, { ...props, notificationTarget }));
  const notify = () => { for (const update of activity) update(); };
  const notices = text => [...host.querySelectorAll('.friends-attachment-group > p[role="status"]')]
    .filter(node => node.textContent === text);
  const waiting = 'Галерея ожидает проверки возможности доставки.';
  const paused = 'Отправка галереи приостановлена: изменился состав устройств получателя.';
  const retry = () => [...host.querySelectorAll('button')].find(button => button.textContent.trim() === 'Повторить отправку');
  const receipts = () => host.querySelectorAll('.friends-outgoing-message [aria-label="Доставлено"]').length;
  const fact = galleryDelivery => ({ status:'ready',items:[{ messageId:first, deliveryStatus:'device-delivered', galleryDelivery }] });
  try {
    render({ peerId, messageId:first });
    const opening = await request(opens, 0, [peerId, null]);
    render();
    opening.resolve({ status:'ready', peerId, deliveryToken, attachmentToken, nextCursor:null, unreadFrom:1, items:[
      template(first, 0, 'device-delivered'),
      { messageId:incoming, sequence:1, text:'Incoming unread marker' },
      template(second, 1, 'device-delivered'),
      template(third, 2, 'expired'),
    ] });
    await until(() => notices(waiting).length === 1 && receipts() === 2, 'Gallery waiting did not coexist with individual receipts');
    check(host.querySelectorAll('.friends-attachment-group').length === 2 && !retry(),
      'A gallery split at the unread divider duplicated its status or offered premature retry');

    notify();
    (await request(reads, 0, [peerId, deliveryToken, [first]])).resolve(fact('audience-changed'));
    await until(() => notices(paused).length === 1, 'A partial receipt prevented the active gallery from refreshing');
    check(notices(waiting).length === 0 && receipts() === 2 && !retry() && retries.length === 0,
      'The gallery hold downgraded a receipt or enabled file retry');

    notify();
    (await request(reads, 1, [peerId, deliveryToken, [first]])).resolve(fact('pending'));
    await until(() => notices(paused).length === 0, 'Current gallery state did not clear the advisory hold');
    check(!retry() && receipts() === 2, 'An unsettled original gallery allowed retry');
    notify();
    (await request(reads, 2, [peerId, deliveryToken, [first]])).resolve(fact(undefined));
    await until(retry, 'Settlement did not restore the usual expired member action');
    notify();
    await delay(65);
    check(reads.length === 3 && receipts() === 2 && retries.length === 0,
      'A settled group kept polling or changed the existing receipt and retry behavior');
  } finally {
    flushSync(() => renderer.unmount());
    host.remove();
  }
}

async function runFriendsGalleryComposer() {
  const host = document.body.appendChild(document.createElement('div'));
  const renderer = createRoot(host);
  const opens = [], reads = [], selections = [], pastes = [], removals = [], cancellations = [], gallerySends = [], textSends = [], saves = [], closes = [];
  const updates = new Set(), clears = new Set();
  const originalFocus = document.hasFocus;
  let focused = true;
  document.hasFocus = () => focused;
  const token = '1'.repeat(32), newToken = '2'.repeat(32), draftToken = '3'.repeat(32), sendToken = '4'.repeat(32);
  const selection1 = 'a'.repeat(32), selection2 = 'b'.repeat(32), selection3 = 'c'.repeat(32);
  const caption = 'Keep the gallery caption';
  const first = { attachmentId:'1'.repeat(32), name:'First photo.png', bytes:512, mediaType:'image/png' };
  const second = { attachmentId:'2'.repeat(32), name:'Second video.webm', bytes:1025, mediaType:'video/webm' };
  const selected = (draftToken, ...attachments) => ({ status:'selected', draftToken, attachments });
  const page = (attachmentToken, canSendGallery = true) => ({ status:'ready', peerId, attachmentToken, canSendGallery,
    draftToken, sendToken, draft:caption, items:[], nextCursor:null });
  const transport = {
    get: input => deferred(reads, [input]), select: input => deferred(selections, [input]),
    paste: input => deferred(pastes, [input]),
    remove: input => deferred(removals, [input]), cancel: input => deferred(cancellations, [input]),
    send: input => deferred(gallerySends, [input]), close: input => { closes.push(input); return Promise.resolve({ status:'cancelled' }); },
    onChanged(callback) { updates.add(callback); return () => updates.delete(callback); },
  };
  const props = { list: () => { throw Error('Gallery composer opened an unrelated list'); },
    read: () => { throw Error('Gallery composer opened unrelated history'); },
    open:(...args) => deferred(opens, args), gallery:transport,
    saveDraft:(...args) => deferred(saves, args), send:(...args) => deferred(textSends, args),
    runConversationOperation: operation => operation(),
    onClear(callback) { clears.add(callback); return () => clears.delete(callback); } };
  const render = notificationTarget => renderer.render(createElement(FriendsConversations, { ...props, notificationTarget }));
  const form = () => host.querySelector('.friends-draft-editor');
  const field = () => form()?.querySelector('textarea');
  const control = label => [...(form()?.querySelectorAll('button') ?? [])].find(button => button.textContent.trim() === label);
  const send = () => form()?.querySelector('button[type="submit"]');
  const audience = (attachmentToken = token) => ({ peerId, token:attachmentToken });
  const notify = () => { for (const update of updates) update(); };
  const blur = () => {
    focused = false;
    flushSync(() => { window.dispatchEvent(new Event('blur')); for (const clear of clears) clear(); });
  };
  const focus = () => { focused = true; window.dispatchEvent(new Event('focus')); };
  const target = { peerId, messageId:'d'.repeat(64) };
  try {
    render(target);
    const stock = await request(opens, 0, [peerId, null]);
    render();
    stock.resolve(page(token, false));
    await until(() => send() && !send().disabled, 'Stock text composer could not send');
    check(reads.length === 0 && !control('Добавить галерею'), 'Stock unexpectedly received gallery actions');
    blur(); focus();
    check(!form() && opens.length === 1, 'Ordinary blur automatically reopened a protected conversation');

    render(target);
    const enabled = await request(opens, 1, [peerId, null]);
    render();
    enabled.resolve(page(token));
    (await request(reads, 0, [audience()])).resolve({ status:'unavailable' });
    const retry = await until(() => control('Повторить'), 'Uncertain gallery read had no recovery action');
    check(send().disabled && !host.textContent.includes(first.name), 'Unavailable gallery emitted a caption or stale metadata');
    retry.click();
    (await request(reads, 1, [audience()])).resolve({ status:'none' });
    (await until(() => !control('Добавить галерею')?.disabled && control('Добавить галерею'), 'Gallery picker not ready after retry')).click();
    (await request(selections, 0, [audience()])).resolve(selected(selection1, first));
    await until(() => form().textContent.includes(first.name) && send().disabled, 'Single media file became a sendable group');
    form().dispatchEvent(new Event('submit', { bubbles:true, cancelable:true }));
    check(textSends.length === 0 && gallerySends.length === 0, 'Single file gallery submitted a separate caption');
    control('Добавить файлы').click();
    const add = await request(selections, 1, [{ ...audience(), draftToken:selection1 }]);
    blur();
    check(!form() && !host.textContent.includes(first.name) && closes.length === 0, 'Native blur leaked metadata or closed the protected gallery');
    focus();
    add.resolve(selected(selection2, first, second));
    (await request(opens, 2, [peerId, null])).resolve(page(newToken));
    (await request(reads, 2, [audience(newToken)])).resolve({ status:'busy' });
    await until(() => control('Повторить'), 'Busy gallery offered no visible retry');
    notify();
    (await request(reads, 3, [audience(newToken)])).resolve(selected(selection2, first, second));
    await until(() => !send().disabled && form().textContent.includes(second.name), 'Gallery did not rehydrate in the reopened conversation');
    [...form().querySelectorAll('button')].find(button => button.getAttribute('aria-label') === 'Удалить вложение ' + second.name).click();
    (await request(removals, 0, [{ ...audience(newToken), draftToken:selection2, attachmentId:second.attachmentId }]))
      .resolve(selected(selection3, first));
    await until(() => send().disabled && !form().textContent.includes(second.name), 'Removing a file did not retire the previous selection');
    control('Отменить галерею').click();
    (await request(cancellations, 0, [{ ...audience(newToken), draftToken:selection3 }])).resolve({ status:'cancelled' });
    await until(() => !send().disabled && !form().textContent.includes(first.name) && field().value === caption,
      'Cancel destroyed the caption or left text sending blocked');

    control('Добавить галерею').click();
    (await request(selections, 2, [audience(newToken)])).resolve(selected(selection1, first, second));
    await until(() => !send().disabled && form().textContent.includes(second.name), 'Gallery could not be selected again');
    send().click();
    (await request(gallerySends, 0, [{ ...audience(newToken), draftToken:selection1, caption }])).resolve({ status:'queued' });
    (await request(saves, 0, [peerId, '', draftToken])).resolve({ status:'saved' });
    await until(() => field().value === '' && !form().textContent.includes(first.name), 'Queued gallery left its caption or handles visible');
    check(textSends.length === 0 && gallerySends.length === 1, 'Gallery fired ordinary send or was queued twice');

    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(field(), 'Text after scope error');
    field().dispatchEvent(new InputEvent('input', { bubbles:true, inputType:'insertText' }));
    (await request(saves, 1, [peerId, 'Text after scope error', draftToken])).resolve({ status:'saved' });

    const text = new DataTransfer();
    text.setData('text/plain', 'Just pasted text');
    const textPaste = new ClipboardEvent('paste', { clipboardData:text, bubbles:true, cancelable:true });
    check(field().dispatchEvent(textPaste) && !textPaste.defaultPrevented && pastes.length === 0,
      'Paw intercepted an ordinary text paste');
    const files = new DataTransfer();
    files.items.add(new File(['hello'], 'pasted.txt', { type:'text/plain' }));
    const attachmentPaste = new ClipboardEvent('paste', { clipboardData:files, bubbles:true, cancelable:true });
    check(!field().dispatchEvent(attachmentPaste) && attachmentPaste.defaultPrevented, 'Paw did not handle an eligible file paste');
    const pasted = await request(pastes, 0, [{ ...audience(newToken),
      files:[{ name:'pasted.txt', bytes:new Uint8Array([104, 101, 108, 108, 111]) }] }]);
    pasted.resolve({ ...selected(selection3, { ...first, name:'pasted.txt', bytes:5, mediaType:'application/octet-stream' }), single:true });
    await until(() => form().textContent.includes('pasted.txt') && control('Отправить файл'),
      'Pasted file did not appear in protected review');
    check(gallerySends.length === 1 && textSends.length === 0, 'Clipboard event sent before user confirmation');
    control('Отправить файл').click();
    (await request(gallerySends, 1, [{ ...audience(newToken), draftToken:selection3, caption:'' }])).resolve({ status:'queued' });
    await until(() => !form().textContent.includes('pasted.txt') && field().value === 'Text after scope error',
      'Sending a pasted file destroyed plain-text draft or retained clipboard metadata');
    check(saves.length === 2 && textSends.length === 0 && pasted.args[0].files[0].bytes.every(byte => byte === 0),
      'A pasted single file changed draft history or retained a renderer buffer');

    notify();
    (await request(reads, 4, [audience(newToken)])).resolve({ status:'unavailable' });
    (await until(() => control('Отменить галерею и оставить текст'), 'Gallery error did not offer explicit text recovery')).click();
    await until(() => !send().disabled && field().value === 'Text after scope error' && !control('Добавить галерею'),
      'Explicit scoped discard did not allow text after a persistent gallery error');
    check(textSends.length === 0 && closes.length === 1 && closes[0].token === newToken && closes[0].discard === true,
      'Scoped discard sent or lost text, or used a stale attachment token');
    notify();
    check(reads.length === 5 && !send().disabled, 'An activity notification restored the abandoned gallery scope');
  } finally {
    flushSync(() => renderer.unmount());
    document.hasFocus = originalFocus;
    host.remove();
  }
  check(closes.length === 2 && closes[1].token === newToken && !Object.hasOwn(closes[1], 'discard'), 'Explicit conversation unmount did not close its exact gallery audience');
}

async function runFriendsLinkPreviewActions() {
  const host = document.createElement('div');
  document.body.append(host);
  const renderer = createRoot(host);
  const originalDesktop = window.desktop;
  const opens = [], saves = [], preparations = [], sends = [], clears = new Set();
  const href = 'https://preview-fixture.pawtalk.com/post';
  const initial = 'Read this ' + href;
  const suffix = String.fromCharCode(10, 10) + '> [Fixture title — preview-fixture.pawtalk.com](' + href + ')';
  const token = '1'.repeat(32);
  const sendToken = '2'.repeat(32);
  const messageId = 'c'.repeat(64);
  const page = { status:'ready', peerId, draftToken:token, sendToken, draft:initial, items:[], nextCursor:null };
  window.desktop = { ...originalDesktop, prepareFriendsLinkPreview: input => deferred(preparations, [input]) };
  const props = {
    list: () => { throw Error('Link preview opened an unrelated list'); },
    read: () => { throw Error('Link preview opened unrelated history'); },
    open: (...args) => deferred(opens, args),
    saveDraft: (...args) => deferred(saves, args),
    send: (...args) => deferred(sends, args),
    runConversationOperation: operation => operation(),
    onClear(callback) { clears.add(callback); return () => clears.delete(callback); },
  };
  const render = notificationTarget => renderer.render(createElement(FriendsConversations, { ...props, notificationTarget }));
  const control = label => [...host.querySelectorAll('.friends-draft-editor button')].find(button =>
    button.textContent.trim() === label && !button.disabled);
  const add = () => control('Добавить предпросмотр ссылки');
  const remove = () => control('Удалить предпросмотр ссылки');
  const field = () => host.querySelector('.friends-draft-editor textarea');
  const edit = value => {
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(field(), value);
    field().dispatchEvent(new InputEvent('input', { bubbles:true, inputType:'insertText' }));
  };
  const prepare = (index, text, selectedHref = href) => request(preparations, index, [{ peerId, token, text, href:selectedHref }]);
  const save = (index, text) => request(saves, index, [peerId, text, token]);
  try {
    render({ peerId, messageId });
    const opening = await request(opens, 0, [peerId, null]);
    render();
    opening.resolve(page);
    const previewAction = await until(add, 'A saved draft with one HTTPS link lacked the explicit action');
    check(preparations.length === 0, 'An eligible draft requested a preview automatically');
    previewAction.click();
    check(saves.length === 0, 'Preparation redundantly rewrote the already persisted draft');
    (await prepare(0, initial)).resolve({ status:'ready', text:initial + suffix });
    (await save(0, initial + suffix)).resolve({ status:'saved' });
    await until(remove, 'A saved preview did not offer safe removal');
    check(field().value === initial + suffix && preparations.length === 1,
      'The preview transformed the draft unexpectedly or performed an automatic request');
    host.querySelector('.chat-preview-toggle').click();
    const quote = await until(() => host.querySelector('.chat-compose-preview .chat-markdown-quote'),
      'Prepared draft did not render through the existing Markdown quote');
    check(quote.textContent.includes('Fixture title') && !host.querySelector('.chat-compose-preview a, .chat-compose-preview img, .chat-compose-preview iframe'),
      'Prepared draft preview loaded remote media or changed its text projection');
    host.querySelector('.chat-preview-toggle').click();

    const edited = 'Edited introduction. ' + initial;
    edit(edited + suffix);
    (await save(1, edited + suffix)).resolve({ status:'saved' });
    (await until(remove, 'Editing the draft before its preview lost safe removal')).click();
    (await save(2, edited)).resolve({ status:'saved' });
    await until(() => field().value === edited && add(), 'Removing deleted a body edit or left the generated preview');

    const hiddenLink = 'Only code: ' + String.fromCharCode(96) + href + String.fromCharCode(96);
    edit(hiddenLink);
    (await save(3, hiddenLink)).resolve({ status:'saved' });
    await until(() => field().value === hiddenLink && !add(), 'Code block URL got a network preparation control');
    const secondHref = 'https://other-preview-fixture.pawtalk.com/another';
    const multiple = initial + ' and ' + secondHref;
    edit(multiple);
    (await save(4, multiple)).resolve({ status:'saved' });
    const select = await until(() => host.querySelector('select[aria-label="Ссылка для предпросмотра"]'),
      'A draft with distinct HTTPS links lacked the preview selector');
    check(field().value === multiple && select.value === '' && !add() && preparations.length === 1,
      'A multi-link draft implicitly selected or requested a URL');
    select.value = secondHref;
    select.dispatchEvent(new Event('change', { bubbles:true }));
    await until(add, 'Choosing the second link did not expose explicit preparation');
    check(preparations.length === 1, 'Selecting a link performed a lookup without confirmation');

    const newText = 'Uncommitted but eligible ' + href;
    edit(newText);
    const waitingSave = await save(5, newText);
    (await until(add, 'An edited eligible draft lost manual preparation')).click();
    await delay(65);
    check(preparations.length === 1 && saves.length === 6, 'Preparation reached the bridge before its exact save or started a duplicate save');
    waitingSave.resolve({ status:'saved' });
    const stale = await prepare(1, newText);
    const latest = 'More author edits ' + href;
    edit(latest);
    (await save(6, latest)).resolve({ status:'saved' });
    stale.resolve({ status:'ready', text:newText + suffix });
    await until(() => field().value === latest && add(), 'An old preview replaced a newly saved draft or stayed busy');
    check(saves.length === 7 && !remove(), 'An old preview performed a protected write');

    add().click();
    const pending = await prepare(2, latest);
    (await until(() => control('Отправить'), 'Checking a link prevented ordinary send')).click();
    (await request(sends, 0, [peerId, latest, sendToken])).resolve({ status:'unavailable' });
    await until(() => control('Отправить'), 'Ordinary send did not settle');
    pending.resolve({ status:'ready', text:latest + suffix });
    await delay(65);
    check(field().value === latest && saves.length === 7 && !remove(),
      'The network response altered a draft after ordinary send bypassed the preview');

    (await until(add, 'Missing explicit retry after send')).click();
    const revoked = await prepare(3, latest);
    for (const clear of [...clears]) clear();
    revoked.resolve({ status:'ready', text:latest + suffix });
    await until(() => !field(), 'Lock left the draft visible');
    check(saves.length === 7 && preparations.length === 4, 'A response under an old draft lease revived the draft or caused another request');

    render({ peerId, messageId:'d'.repeat(64) });
    const reopened = await request(opens, 1, [peerId, null]);
    render();
    reopened.resolve({ ...page, draft:latest + suffix });
    (await until(remove, 'A prepared preview could not be removed after reopening the draft')).click();
    (await save(7, latest)).resolve({ status:'saved' });
    await until(() => field().value === latest && add(), 'Reopening and removing did not preserve the body');
    check(preparations.length === 4, 'Reopening a saved preview started another lookup');

    edit(multiple);
    (await save(8, multiple)).resolve({ status:'saved' });
    const reopenedSelect = await until(() => host.querySelector('select[aria-label="Ссылка для предпросмотра"]'),
      'Reopened multi-link draft lost the preview selector');
    check(reopenedSelect.value === '' && !add(), 'A previous draft retained an approved URL selection');
    reopenedSelect.value = secondHref;
    reopenedSelect.dispatchEvent(new Event('change', { bubbles:true }));
    (await until(add, 'Selected URL could not be confirmed')).click();
    const secondSuffix = String.fromCharCode(10, 10) + '> [Second title — other-preview-fixture.pawtalk.com](' + secondHref + ')';
    (await prepare(4, multiple, secondHref)).resolve({ status:'ready', text:multiple + secondSuffix });
    (await save(9, multiple + secondSuffix)).resolve({ status:'saved' });
    await until(() => remove() && field().value === multiple + secondSuffix, 'The selected second preview was not saved');
  } finally {
    flushSync(() => renderer.unmount());
    window.desktop = originalDesktop;
    host.remove();
  }
}

async function runUnreadDirectoryPagination() {
  const host = document.body.appendChild(document.createElement('div'));
  const root = createRoot(host);
  const reads = [], clears = new Set(), changes = new Set();
  const opened = [];
  let unreadOnly = false;
  const first = { peerId, alias:'First unread directory result', unread:3, favorite:true };
  const second = { peerId:secondPeer, alias:'Second unread directory result', unread:1 };
  const readFriend = { peerId:'d'.repeat(64), alias:'Already read directory result' };
  const invalid = { peerId:'e'.repeat(64), alias:'Invalid or retired page must stay hidden', unread:7 };
  const props = { kind:'friends', list:(...args) => deferred(reads, args), onOpen:peer => opened.push(peer),
    onClear:callback => { clears.add(callback); return () => clears.delete(callback); },
    onChanged:callback => { changes.add(callback); return () => changes.delete(callback); },
    onUnreadOnlyChange:value => { unreadOnly = value; render(); } };
  const render = () => root.render(createElement(FriendsDirectory, { ...props, unreadOnly }));
  const control = label => [...host.querySelectorAll('button')].find(item => !item.disabled && item.textContent.trim() === label);
  const rows = () => [...host.querySelectorAll('.friends-directory-name')].map(item => item.textContent);
  const clickControl = async label => (await until(() => control(label), 'Missing unread directory action ' + label)).click();
  const page = (rows, nextCursor = null) => ({ status:'ready', rows, nextCursor });
  const wake = () => { for (const listener of changes) listener(); };
  try {
    render();
    (await request(reads, 0, [null])).resolve(page([readFriend], 'unread-a'));
    await until(() => rows().includes(readFriend.alias), 'Initial unread fixture did not show the ordinary list');
    check(reads.length === 1, 'The ordinary list began an automatic unread scan');
    await clickControl('Только непрочитанные');
    const empty = await request(reads, 1, ['unread-a']);
    wake();
    wake();
    empty.resolve(page([], 'unread-b'));
    const later = await request(reads, 2, ['unread-b']);
    wake();
    later.resolve(page([first], 'unread-c'));
    const refreshed = await request(reads, 3, [null]);
    await until(() => rows().length === 1 && rows()[0] === first.alias,
      'Frequent activity kept the later unread conversation from being published');
    const refreshingRow = host.querySelector('button[data-friends-conversation]');
    check(refreshingRow && !refreshingRow.disabled, 'Background refresh disabled the visible conversation');
    refreshingRow.focus();
    refreshingRow.click();
    check(opened.at(-1) === peerId && document.activeElement === refreshingRow,
      'Background refresh blocked opening the conversation or removed keyboard focus');
    refreshed.resolve(page([first], 'unread-c'));
    await clickControl('Показать ещё');
    const pendingPage = await request(reads, 4, ['unread-c']);
    const firstButton = host.querySelector('button[data-friends-conversation]');
    check(firstButton && !firstButton.disabled, 'Loading another directory page disabled the visible conversation');
    firstButton.focus();
    check(document.activeElement === firstButton, 'The visible conversation lost keyboard focus during page loading');
    firstButton.click();
    check(opened.at(-1) === peerId, 'Visible conversation could not open while another page was loading');
    pendingPage.resolve(page([first, readFriend], 'unread-d'));
    await delay(0);
    check(document.activeElement === firstButton && host.querySelector('button[data-friends-conversation]') === firstButton,
      'Directory continuation did not preserve the focused conversation');
    (await request(reads, 5, ['unread-d'])).resolve(page([invalid], 'unread-c'));
    await until(() => control('Повторить'), 'A cycle in unread continuation did not offer retry');
    check(rows().length === 1 && rows()[0] === first.alias && reads.length === 6,
      'Invalid continuation replaced valid unread results or followed the cycle');
    wake();
    await delay(25);
    check(reads.length === 6, 'An activity wake discarded the unread retry checkpoint');
    await clickControl('Повторить');
    (await request(reads, 6, ['unread-d'])).resolve(page([invalid], 'unread-d'));
    await clickControl('Повторить');
    (await request(reads, 7, ['unread-d'])).resolve({ status:'unavailable' });
    await clickControl('Повторить');
    (await request(reads, 8, ['unread-d'])).resolve(page([second]));
    const afterRetry = await request(reads, 9, [null]);
    await until(() => rows().join(',') === [first.alias, second.alias].join(','),
      'Retry did not keep existing unread results in their original order');
    afterRetry.resolve(page([first, second]));

    const onlineUntilMs = Date.now() + 60_000;
    await clickControl('В сети');
    (await request(reads, 10, [null, undefined, undefined, true])).resolve(page([{ ...first, onlineUntilMs }]));
    const query = host.querySelector('input[type="search"]');
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(query, 'current search');
    query.dispatchEvent(new Event('input', { bubbles:true }));
    await clickControl('Найти');
    (await request(reads, 11, [null, undefined, 'current search', true])).resolve(page([], 'online-a'));
    const cancelled = await request(reads, 12, ['online-a', undefined, 'current search', true]);
    await clickControl('Только непрочитанные');
    cancelled.resolve(page([{ ...readFriend, onlineUntilMs }], 'online-b'));
    await until(() => rows().includes(readFriend.alias) && control('Только непрочитанные')?.getAttribute('aria-pressed') === 'false',
      'Turning off the filter left the ordinary list loading');
    check(reads.length === 13, 'Turning off unread continued the automatic scan');

    await clickControl('Только непрочитанные');
    const stale = await request(reads, 13, ['online-b', undefined, 'current search', true]);
    for (const clear of clears) clear();
    await clickControl('Обновить список');
    (await request(reads, 14, [null])).resolve(page([second], 'restored-unread'));
    await until(() => rows().includes(second.alias), 'Reopening after revoke did not get its own unread list');
    stale.resolve({ status:'locked' });
    await delay(25);
    check(rows().includes(second.alias) && !rows().includes(invalid.alias) && reads.length === 15,
      'A late locked response cleared the new view or restarted the old unread scan');
    await clickControl('Показать ещё');
    (await request(reads, 15, ['restored-unread'])).resolve({ status:'storage-uninitialized' });
    await until(() => !rows().length && host.textContent.includes('ещё не создано'),
      'Missing current protected storage left unread rows on screen');
  } finally {
    flushSync(() => root.unmount());
    host.remove();
  }
}

async function runPawLockSettings() {
  const host = document.body.appendChild(document.createElement('div'));
  const root = createRoot(host);
  let configuration = { state:'off', idleMinutes:5, availability:'unavailable' };
  const changes = [];
  let opened = 0;
  let locked = 0;
  const control = label => [...host.querySelectorAll('button')].find(item => item.textContent.trim() === label);
  const render = () => root.render(createElement(PawLockSettings, {
    get: async () => configuration,
    change: request => deferred(changes, [request]),
    lock: async () => { locked++; return true; },
    openSignIn: async () => { opened++; return true; },
  }));
  try {
    render();
    await until(() => control('Открыть параметры входа Windows'), 'Missing Hello recovery action');
    check(!control('Включить блокировку Paw'), 'Paw offered enable without a native verifier');
    control('Открыть параметры входа Windows').click();
    await until(() => opened === 1, 'Sign-in settings action was not forwarded');
    flushSync(() => root.unmount());
    configuration = { ...configuration, availability:'available' };
    const activeRoot = createRoot(host);
    activeRoot.render(createElement(PawLockSettings, {
      get: async () => configuration,
      change: request => deferred(changes, [request]),
      lock: async () => { locked++; return true; },
      openSignIn: async () => { opened++; return true; },
    }));
    await until(() => control('Включить блокировку Paw'), 'Available Hello did not offer enable');
    const select = host.querySelector('select');
    select.value = '1';
    select.dispatchEvent(new Event('change', { bubbles:true }));
    control('Включить блокировку Paw').click();
    const cancelled = await request(changes, 0, [{ enabled:true, idleMinutes:1 }]);
    check(control('Включить блокировку Paw')?.disabled, 'Enable remained interactive during Hello verification');
    cancelled.resolve('cancelled');
    await until(() => host.textContent.includes('Настройка не изменена.'), 'Cancelled Hello did not preserve the off state');
    control('Включить блокировку Paw').click();
    (await request(changes, 1, [{ enabled:true, idleMinutes:1 }])).resolve('saved');
    await until(() => control('Заблокировать Paw сейчас'), 'Verified enable did not show lock control');
    control('Заблокировать Paw сейчас').click();
    await until(() => locked === 1, 'Manual Paw lock was not forwarded');
    activeRoot.unmount();
  } finally { host.remove(); }
}

const result = document.getElementById('test-result');
run().then(runUnreadDirectoryPagination).then(runInteractiveCardActions).then(runInteractiveCreationForms).then(runFirstContactActions).then(runOwnInvitationActions).then(runPeerProfileActions).then(runFirstDeviceUnavailable).then(runIdentityRecovery).then(runNotificationTargetNavigation).then(runWindowsNotificationAvailability).then(runAuthenticatedTextMutationActions).then(runMutationOnlyMessageMenu).then(runFriendsTypingLifecycle).then(runSharedPinsActions).then(runFriendsVoiceActions).then(runFriendsVideoActions).then(runFriendsAttachmentGroupHistory).then(runFriendsPreviewOnlyHistory).then(runFriendsAttachmentGroupUnreadBoundary).then(runFriendsQueuedDraftConfirmation).then(runFriendsTransientSending).then(runFriendsTextRetryReadiness).then(runFriendsGalleryDeliveryStatus).then(runFriendsGalleryComposer).then(runFriendsLinkPreviewActions).then(runPawLockSettings).then(() => {
  result.textContent = 'FRIENDS_RENDERER_PASS';
}, error => {
  result.textContent = 'FRIENDS_RENDERER_FAIL: ' + error.message;
});
</script></body></html>`;

async function findDevToolsTarget(profile, fixtureURL, signal) {
  const activePortFile = path.join(profile, 'DevToolsActivePort');
  for (;;) {
    signal.throwIfAborted();
    try {
      const activePort = await readFile(activePortFile, { encoding: 'utf8', signal });
      const port = Number(activePort.split(/\r?\n/, 1)[0]);
      if (Number.isInteger(port) && port > 0 && port <= 65535) {
        const origin = `127.0.0.1:${port}`;
        const response = await fetch(`http://${origin}/json/list`, { signal, redirect: 'error' });
        const pages = await response.json();
        const match = pages.find(page => page.type === 'page' && page.url === fixtureURL);
        if (match) {
          const target = new URL(match.webSocketDebuggerUrl);
          if (target.protocol === 'ws:' && target.host === origin) return target.href;
        }
      }
    } catch (error) {
      if (signal.aborted) throw signal.reason;
      const stillWritingPort = error.code === 'EBUSY' && error.path === activePortFile;
      if (error.code && error.code !== 'ENOENT' && !stillWritingPort) throw error;
    }
    await delay(50, undefined, { signal });
  }
}

async function evaluateDevTools(socket, id, expression, signal) {
  const replies = on(socket, 'message', { signal, close: ['close'] });
  try {
    socket.send(JSON.stringify({ id, method: 'Runtime.evaluate', params: { expression, awaitPromise: true, returnByValue: true } }));
    for await (const [event] of replies) {
      const message = JSON.parse(event.data);
      if (message.id !== id) continue;
      const error = message.error ?? message.result?.exceptionDetails;
      if (error) throw new Error(`DevTools evaluation failed: ${JSON.stringify(error)}`, { cause: error });
      return message.result.result.value;
    }
  } finally {
    await replies.return();
  }
  throw new Error('Chromium closed the DevTools connection');
}

test('Friends renderer only shows current list and addressed history while open', {
  skip: chromium ? false : 'Set PAWTALK_CHROMIUM_EXE to an installed Chromium browser', timeout: 110_000,
}, async t => {
  const { createServer } = await import('vite');
  const artifactDirectory = path.resolve(appDirectory, '../../../plans/friends-dm/renderer-probe');
  await mkdir(artifactDirectory, { recursive: true });
  const directory = await mkdtemp(path.join(artifactDirectory, 'friends-'));
  assert.equal(path.dirname(directory), artifactDirectory);
  const domLog = path.join(directory, 'dom.log');
  const stderr = path.join(directory, 'browser.log');
  const profile = path.join(directory, 'browser-profile');
  const server = await createServer({
    configFile: path.join(appDirectory, 'vite.config.ts'),
    cacheDir: path.join(directory, 'vite-cache'),
    server: { port: 0, strictPort: true, ws: false },
    plugins: [{
      name: 'friends-conversation-renderer-fixture',
      configureServer(vite) {
        vite.middlewares.use((request, response, next) => {
          if (request.url !== fixturePath) return next();
          vite.transformIndexHtml(fixturePath, fixture).then(html => {
            response.setHeader('Content-Type', 'text/html; charset=utf-8');
            response.end(html);
          }).catch(next);
        });
      },
    }],
  });
  let passed = false;
  let child;
  let closed;
  let socket;
  try {
    await server.listen(0);
    const { port } = server.httpServer.address();
    const fixtureURL = `http://127.0.0.1:${port}${fixturePath}`;
    const errorFile = openSync(stderr, 'w');
    try {
      child = spawn(chromium, [
        '--headless=new', '--disable-gpu', '--disable-background-networking', '--disable-sync',
        '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--no-proxy-server',
        '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
        '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0', `--user-data-dir=${profile}`, fixtureURL,
      ], { cwd: appDirectory, windowsHide: true, stdio: ['ignore', 'ignore', errorFile] });
    } finally {
      closeSync(errorFile);
    }
    const browser = new AbortController();
    closed = new Promise(resolve => child.once('close', resolve));
    child.once('error', error => browser.abort(error));
    child.once('exit', (code, signal) => browser.abort(new Error(`Chromium exited before reporting a result (${code ?? signal})`)));
    // Include a cold Vite optimizer run and real browser timer/decoder work.
    const signal = AbortSignal.any([t.signal, browser.signal, AbortSignal.timeout(90_000)]);
    const target = await findDevToolsTarget(profile, fixtureURL, signal);
    socket = new WebSocket(target);
    socket.addEventListener('error', () => browser.abort(new Error('Chromium DevTools connection failed')), { once: true });
    await once(socket, 'open', { signal });
    const observeResult = `new Promise(resolve => {
      const observer = new MutationObserver(readResult);
      function readResult() {
        const value = document.getElementById('test-result')?.textContent;
        if (value) {
          observer.disconnect();
          resolve(value);
        }
      }
      observer.observe(document, { subtree: true, childList: true, characterData: true });
      readResult();
    })`;
    let result;
    for (let id = 1; ; id++) {
      try {
        result = await evaluateDevTools(socket, id, observeResult, signal);
        break;
      } catch (error) {
        // Vite can reload the page once cold dependency optimization ends.
        // Wait for that document's fixture result under the same deadline.
        if (error.cause?.code !== -32000 || error.cause.message !== 'Execution context was destroyed.') throw error;
      }
    }
    assert.equal(result, 'FRIENDS_RENDERER_PASS');
    const geometry = await evaluateDevTools(socket, 1000, 'window.sidebarGeometry', signal);
    assert.equal(geometry?.length, 2);
    console.log('Friends sidebar geometry:', JSON.stringify(geometry));
    passed = true;
  } catch (error) {
    let dom = 'No fixture DOM was available from Chromium.';
    if (socket?.readyState === WebSocket.OPEN) {
      dom = await evaluateDevTools(socket, 2, 'document.documentElement.outerHTML', AbortSignal.timeout(2000)).catch(() => dom);
    }
    await writeFile(domLog, dom);
    throw new Error(`${error.message}\nFixture DOM: ${domLog}\nChromium stderr: ${stderr}`, { cause: error });
  } finally {
    socket?.close();
    child?.kill();
    await closed;
    await server.close();
    if (passed) await rm(directory, { recursive: true, force: true, maxRetries: 4 });
  }
});
