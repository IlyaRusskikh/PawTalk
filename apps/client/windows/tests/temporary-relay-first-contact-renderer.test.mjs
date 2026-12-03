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
const serverId = 'a'.repeat(32), peer = 'b'.repeat(64), token = 'c'.repeat(32);
const code = 'D'.repeat(43), card = 'signed-room-card';
const calls = [];
const expiresAtMs = Date.now() + 120000;
let enroll = 'roster-pending', contactReady = false, completeIssue, revoked = false, foreign = false, failingCursor = true;
let privacyClear;
window.desktop = {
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
  onFriendsHistoryCleared(clear) { privacyClear = clear; return () => { privacyClear = undefined; }; },
};
const root = createRoot(document.querySelector('#root'));
const render = (friendsAvailable, address = 'pawtalk://192.168.1.1:19000/room') => flushSync(() =>
  root.render(createElement(TemporaryRelayEnrollment, { key: address, serverId, address, friendsAvailable })));
const check = (condition, label) => { if (!condition) throw Error(label); };
const wait = async (probe, label) => {
  for (let index = 0; index < 70; index++) {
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
async function exercise() {
  render(true, 'pawtalk://example.invalid:19000/room');
  check(!button(connect) && calls.length === 0, 'Nonlocal address exposed temporary access');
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
  render(false);
  check(!button(issue) && !document.querySelector('form'), 'Locked Friends left contact actions visible');
  check(localStorage.length === 0, 'Room invitation was persisted by renderer');
}
exercise().then(() => finish('PASS'), error => finish('FAIL: ' + error.message));
function finish(result) { return fetch('/temporary-friends-result', { method: 'POST', body: result }); }
</script></body></html>`;

test('temporary room first contact requires local admission and clears invitation secrets on privacy loss', {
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
