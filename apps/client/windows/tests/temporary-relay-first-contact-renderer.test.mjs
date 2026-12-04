import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const chromium = process.env.PAWTALK_CHROMIUM_EXE;
const app = fileURLToPath(new URL('../', import.meta.url));
const route = '/temporary-friends-test.html';
const fixture = `<!doctype html><html lang="ru"><body><div id="root"></div>
<script type="module">
import { createElement } from 'react';
import { flushSync } from 'react-dom';
import { createRoot } from 'react-dom/client';
import { TemporaryRelayEnrollment } from '/src/TemporaryRelayFirstContact.tsx';
import { initializeLanguage } from '/src/i18n.ts';
const serverId = 'a'.repeat(32), peer = 'b'.repeat(64), token = 'c'.repeat(32);
const anotherRoom = 'f'.repeat(32), syncPeer = 'd'.repeat(64);
const code = 'D'.repeat(43), card = 'signed-room-card';
const calls = [];
const expiresAtMs = Date.now() + 120000;
let enroll = 'roster-pending', contactReady = false, completeIssue, revoked = false, foreign = false, failingCursor = true;
const clearListeners = new Set();
const privacyClear = () => clearListeners.forEach(clear => clear());
let syncState = 'off', syncStatus = 'ready', deviceName = 'Мой ноутбук', completeSyncList, holdSyncList = false, finishApproval;
let confirmRevoke = false;
let renewalPending = false, finishRenewal;
let language = 'ru';
window.desktop = {
  getLanguage: async () => language,
  friendsRelayLocalEnrollmentPreview: async room => { calls.push(['enroll', room]); return { status: 'ready', token }; },
  friendsRelayLocalEnrollmentApply: async value => { calls.push(['apply', value]); return { status: enroll, canStartFirstContact: contactReady }; },
  issueTemporaryFriendsInvite: room => {
    calls.push(['issue', room]);
    return new Promise(resolve => { completeIssue = () => resolve({
      status: 'issued', codeId: token, friendCode: code, cardText: card, expiresAtMs,
    }); });
  },
  listTemporaryFriendsInvites: async (room, cursor) => {
    calls.push(['list', room, cursor]);
    if (cursor === 'more' && failingCursor) {
      failingCursor = false;
      return { status: 'unavailable' };
    }
    return { status: 'ready', codes: cursor && !revoked ? [{ codeId: token, createdAtMs: Date.now(), expiresAtMs }] : [],
      nextCursor: cursor || revoked ? null : 'more' };
  },
  revokeTemporaryFriendsInvite: async (room, codeId) => { calls.push(['revoke', room, codeId]); revoked = true; return { status: 'revoked' }; },
  previewTemporaryFriendsFirstContact: async (...args) => {
    calls.push(['preview', ...args]);
    return { status: 'ready', serverId: foreign ? 'e'.repeat(32) : serverId, peerProfileId: peer, token };
  },
  previewFriendsFirstContact() { throw Error('Temporary request used public lookup'); },
  queueFriendsFirstContact: async value => { calls.push(['queue', value]); return { status: 'queued' }; },
  listTemporaryFriendsOwnDeviceSync: async room => {
    calls.push(['sync-list', room]);
    const result = syncStatus === 'ready' ? { status: 'ready', devices: [{ deviceId: syncPeer, name: deviceName, status: syncState }] }
      : { status: syncStatus };
    if (holdSyncList) return new Promise(resolve => { completeSyncList = () => resolve(result); });
    return result;
  },
  changeTemporaryFriendsOwnDeviceSync: async (room, target, action) => {
    calls.push(['sync-change', room, target, action]);
    if (action === 'approve') {
      syncState = 'waiting';
      return new Promise(resolve => { finishApproval = () => resolve({ status: 'waiting' }); });
    }
    syncState = confirmRevoke ? 'off' : 'closing';
    return { status: confirmRevoke ? 'closed' : 'closing' };
  },
  listTemporaryFriendsRelationships: async room => {
    calls.push(['friends-from-device', room]);
    return { status: 'ready', contacts: [{ peerId: peer, sourceDeviceId: syncPeer }] };
  },
  approveTemporaryFriendsRelationship: async (room, source, target) => {
    calls.push(['friend-confirm', room, source, target]);
    return { status: 'waiting' };
  },
  listTemporaryFriendsDeliveryRenewals: async room => {
    calls.push(['renewals', room]);
    return { status: 'ready', routes: [{ peerId: peer, peerDeviceId: syncPeer, pending: renewalPending }] };
  },
  renewTemporaryFriendsDelivery: (room, target, device) => {
    calls.push(['renew', room, target, device]);
    return new Promise(resolve => { finishRenewal = () => { renewalPending = true; resolve({ status: 'waiting' }); }; });
  },
  onFriendsHistoryCleared(clear) { clearListeners.add(clear); return () => { clearListeners.delete(clear); }; },
};
const root = createRoot(document.querySelector('#root'));
const render = (friendsAvailable, address = 'pawtalk://192.168.1.1:19000/room', room = serverId) => flushSync(() =>
  root.render(createElement(TemporaryRelayEnrollment, { key: room + address, serverId: room, address,
    name: room === serverId ? 'Моя комната' : 'Другая комната', friendsAvailable })));
const check = (condition, label) => { if (!condition) throw Error(label); };
const wait = async (probe, label, timeout = 1_400) => {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const value = probe();
    if (value) return value;
    await new Promise(resolve => setTimeout(resolve, 20));
  }
  throw Error(label);
};
const button = label => [...document.querySelectorAll('button')]
  .find(item => !item.disabled && item.textContent.trim() === label);
const visible = text => document.body.textContent.includes(text);
const click = async label => (await wait(() => button(label), 'Missing action: ' + label)).click();
const hasCall = (...args) => calls.some(call => JSON.stringify(call) === JSON.stringify(args));
const issue = 'Выпустить приглашение', history = 'История приглашений', connect = 'Подключить временный Relay';
const send = 'Отправить запрос в друзья';
const showSync = 'Показать устройства для синхронизации', refreshSync = 'Обновить список устройств';
const approveSync = 'Разрешить синхронизацию', revokeSync = 'Отозвать доступ к синхронизации';
async function exercise() {
  render(true, 'pawtalk://example.invalid:19000/room');
  check(!button(connect) && !button(showSync) && calls.length === 0, 'Nonlocal address exposed temporary access');
  render(true);
  check(!button(issue) && calls.length === 0, 'Access was exposed or queried before admission');
  await click(connect);
  await wait(() => visible('Актуальность реестра устройств пока не подтверждена'), 'Pending roster was not shown');
  check(!button(issue), 'Pending roster exposed invitation actions');
  enroll = 'already-admitted';
  await click(connect);
  await wait(() => visible('Допуск получен, реестр устройств подтверждён.'), 'Admitted room omitted roster confirmation');
  check(!button(issue), 'Unavailable invitation service exposed its actions');
  contactReady = true;
  await click(connect);
  await wait(() => button(issue), 'Admitted room omitted invitation actions');
  check(calls.length === 6 && hasCall('enroll', serverId) && hasCall('apply', token), 'Wrong enrollment or automatic contact IPC');

  await click(issue);
  check(hasCall('issue', serverId), 'Issued an invitation for another room');
  window.dispatchEvent(new Event('blur'));
  completeIssue();
  await wait(() => button(issue), 'Late issue did not settle');
  check(!document.querySelector('input[readonly]'), 'Late issue exposed a code after blur');
  await click(issue);
  completeIssue();
  await wait(() => document.querySelector('input[readonly]')?.value === code, 'Issued code was not shown');
  check(document.querySelector('textarea[readonly]')?.value === card, 'Issued card was not shown');
  privacyClear();
  await wait(() => !document.querySelector('input[readonly]'), 'Lock left issued material visible');
  await click(history);
  await click('Следующая страница приглашений');
  await click('Повторить');
  await wait(() => button('Следующая страница приглашений'), 'Journal retry did not restart from the first page');
  check(calls.at(-1)[2] === null, 'Journal retry reused a consumed cursor');
  await click('Следующая страница приглашений');
  await click('Отозвать');
  check(hasCall('list', serverId, null) && hasCall('list', serverId, 'more') && !hasCall('revoke', serverId, token),
    'Wrong room journal or revoke without confirmation');
  await click('Подтвердить отзыв');
  await wait(() => visible('Приглашение отозвано.'), 'Revoke was not reported');
  check(hasCall('revoke', serverId, token) && calls.filter(call => call[0] === 'list' && call[2] === null).length === 3,
    'Revoke used another code or omitted refresh');

  const checkCard = () => {
    document.querySelector('form textarea').value = card;
    document.querySelector('form input[type=password]').value = code;
    return click('Проверить карточку и код');
  };
  foreign = true;
  await checkCard();
  await wait(() => visible('Не удалось подготовить или поставить запрос в очередь.'), 'Foreign-room result was not rejected');
  check(!button(send), 'Foreign-room preview exposed the send action');
  foreign = false;
  await checkCard();
  await wait(() => button(send), 'Current room omitted the reviewed request');
  check(hasCall('preview', serverId, card, code) && !document.querySelector('form input[type=password]').value && !hasCall('queue', token),
    'Preview used wrong arguments, retained the code, or submitted automatically');
  await click(send);
  await wait(() => visible('Запрос в друзья добавлен в очередь.'), 'Queue result was not shown');
  check(hasCall('queue', token), 'Send did not use the reviewed token');

  check(visible('Синхронизация своих устройств в комнате «Моя комната»'), 'Sync control did not name the active room');
  check(!hasCall('sync-list', serverId), 'Renderer inspected room peers without user action');
  await click(showSync);
  await wait(() => button(approveSync), 'Eligible device did not expose explicit approval');
  check(visible(deviceName) && hasCall('sync-list', serverId), 'Scoped peer label or room was lost');
  await click(approveSync);
  await wait(() => finishApproval, 'No native approval call');
  check(hasCall('sync-change', serverId, syncPeer, 'approve'), 'Approval used another peer or room');
  window.dispatchEvent(new Event('blur'));
  await wait(() => !visible(deviceName), 'Device name survived native dialog blur');
  window.dispatchEvent(new Event('focus'));
  finishApproval();
  await wait(() => visible('Ожидает подтверждения на втором устройстве.'), 'Fresh list after native dialog omitted pending approval');
  check(!button(approveSync) && button(revokeSync), 'Pending confirmation controls were misleading');
  syncState = 'approved';
  await wait(() => visible('Подключение для синхронизации одобрено.'), 'The waiting view did not refresh after the second device approved', 8_000);
  await click(revokeSync);
  await wait(() => button('Повторить отзыв доступа'), 'Pending revocation omitted explicit retry');
  check(visible('Доступ закрыт на этом устройстве. Relay ещё не подтвердил отзыв.'), 'Partially confirmed revocation was misleading');
  confirmRevoke = true;
  await click('Повторить отзыв доступа');
  await wait(() => visible('Доступ для синхронизации отозван.'), 'The native revocation result was not shown');
  check(hasCall('sync-change', serverId, syncPeer, 'revoke'), 'Revocation used another peer or room');

  const findFriends = 'Найти друзей с другого устройства', confirmFriend = 'Подтвердить друга bbbbbbbb…bbbbbbbb';
  check(!hasCall('friends-from-device', serverId), 'Private friendship candidates loaded before the user asked');
  await click(findFriends);
  await click(confirmFriend);
  await wait(() => visible('Ожидается подтверждение контакта в этой комнате.'), 'The waiting friendship confirmation was not shown');
  check(hasCall('friend-confirm', serverId, syncPeer, peer), 'Friend approval lost the room, contact or source device');

  check(!hasCall('renewals', serverId), 'Private delivery candidates loaded before the user asked');
  await click('Проверить подключения в комнате');
  await click('Проверить доставку');
  check(hasCall('renew', serverId, peer, syncPeer), 'Delivery recovery lost the room or exact device pair');
  window.dispatchEvent(new Event('blur'));
  privacyClear();
  await wait(() => !button('Проверить доставку'), 'Delivery candidate remained visible after blur');
  window.dispatchEvent(new Event('focus'));
  finishRenewal();
  await wait(() => visible('На втором устройстве тоже потребуется подтверждение.'), 'The native dialog return did not refresh the pending approval');
  renewalPending = false;
  await wait(() => !visible('На втором устройстве тоже потребуется подтверждение.'), 'Completed or expired approval did not refresh', 8_000);

  holdSyncList = true;
  await click(showSync);
  await wait(() => completeSyncList, 'Did not start protected list request');
  render(true, undefined, anotherRoom);
  completeSyncList();
  await wait(() => button(showSync), 'Changing room carried over the old room state');
  check(!visible(deviceName) && !button(approveSync) && !hasCall('sync-list', anotherRoom), 'Old room response reached the new room');
  check(!button(confirmFriend) && !hasCall('friends-from-device', anotherRoom), 'The new room inherited a private friendship candidate');
  check(!button('Проверить доставку') && !hasCall('renewals', anotherRoom), 'A different room inherited the delivery recovery candidate');
  holdSyncList = false;
  syncStatus = 'unavailable';
  await click(showSync);
  await wait(() => visible('Синхронизация устройств пока недоступна для этой комнаты.'), 'Unavailable room state missing');
  syncStatus = 'ready';
  await click(refreshSync);
  await wait(() => visible(deviceName), 'Current room did not load fresh state');
  privacyClear();
  await wait(() => !visible(deviceName) && button(showSync), 'Lock left names or button actions visible');
  const listCount = calls.filter(call => call[0] === 'sync-list').length;
  window.dispatchEvent(new Event('focus'));
  check(calls.filter(call => call[0] === 'sync-list').length === listCount, 'Focus reopened a privacy-cleared sync panel');
  language = 'en';
  await initializeLanguage();
  await wait(() => visible('Sync your devices in “Другая комната”'), 'Room sync fieldset is not localized');
  await click('Show devices for sync');
  await wait(() => button('Allow sync'), 'Room sync actions are not localized');
  check(button('Find friends from another device'), 'Finding synced friends is not localized');
  check(button('Check connections in this room'), 'Delivery recovery is not localized');
  render(false);
  check(!button(issue) && !document.querySelector('form'), 'Locked Friends left contact actions visible');
  check(!visible(deviceName) && !button('Show devices for sync'), 'Locked Friends left room sync visible');
  check(localStorage.length === 0, 'Room invitation was persisted by renderer');
}
exercise().then(() => finish('PASS'), error => finish('FAIL: ' + error.message));
function finish(result) { return fetch('/temporary-friends-result', { method: 'POST', body: result }); }
</script></body></html>`;

test('temporary room access scopes first contact and device sync and clears private state on privacy loss', {
  skip: !chromium && 'Set PAWTALK_CHROMIUM_EXE to an installed Chromium browser', timeout: 45_000,
}, async () => {
  const { createServer } = await import('vite');
  const directory = await mkdtemp(path.join(tmpdir(), 'pawtalk-temporary-friends-'));
  const finished = Promise.withResolvers();
  const server = await createServer({ configFile: path.join(app, 'vite.config.ts'), cacheDir: path.join(directory, 'cache'),
    server: { host: '127.0.0.1', port: 0, ws: false }, plugins: [{
      name: 'temporary-friends-renderer-fixture',
      configureServer(vite) {
        vite.middlewares.use((request, response, next) => {
          if (request.method === 'POST' && request.url === '/temporary-friends-result') {
            let result = '';
            request.setEncoding('utf8').on('data', part => { result += part; });
            request.once('end', () => { response.end(); finished.resolve(result); });
            return;
          }
          if (request.url !== route) return next();
          vite.transformIndexHtml(route, fixture).then(html => {
            response.setHeader('Content-Type', 'text/html; charset=utf-8');
            response.end(html);
          }).catch(next);
        });
      },
    }] });
  let browser, closed, deadline;
  try {
    await server.listen(0);
    const { port } = server.httpServer.address();
    browser = spawn(chromium, ['--headless=new', '--disable-gpu', '--disable-background-networking', '--disable-sync',
      '--no-first-run', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
      '--user-data-dir=' + path.join(directory, 'profile'), 'http://127.0.0.1:' + port + route], { windowsHide: true, stdio: 'ignore' });
    closed = once(browser, 'close');
    const result = await Promise.race([finished.promise, closed.then(([code]) => { throw Error('Chromium exited: ' + code); }),
      new Promise((_, reject) => { deadline = setTimeout(() => reject(Error('Chromium did not report the fixture result')), 30_000); })]);
    assert.equal(result, 'PASS');
  } finally {
    clearTimeout(deadline);
    browser?.kill();
    await closed?.catch(() => {});
    await server.close();
    await rm(directory, { recursive: true, force: true, maxRetries: 4 });
  }
});
