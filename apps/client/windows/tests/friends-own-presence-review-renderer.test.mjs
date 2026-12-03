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
const route = '/own-presence-review-test.html';
const fixture = `<!doctype html><html lang="ru"><body><div id="root"></div><output id="result"></output>
<script type="module">
import { createElement } from 'react';
import { flushSync } from 'react-dom';
import { createRoot } from 'react-dom/client';
import { FriendsDeviceRoster } from '/src/FriendsDeviceRoster.tsx';
import { FriendsPeerProfileDialog } from '/src/FriendsPeerProfileDialog.tsx';
import { initializeLanguage } from '/src/i18n.ts';
initializeLanguage('ru');
const profileId = 'a'.repeat(64), localId = 'b'.repeat(64), peer = 'c'.repeat(64), rosterHead = 'd'.repeat(64);
const devices = [{deviceId:localId,current:true}, {deviceId:peer,current:false}];
const root = createRoot(document.querySelector('#root'));
const readers = [], cancelled = [], approvals = [], assignments = [], privacy = new Set();
let available = false;
const choose = title => [...document.querySelectorAll('button')].find(item => item.textContent.trim() === title);
const visible = text => document.body.textContent.includes(text);
const review = () => document.querySelector('[aria-label="Запрос статуса устройства"]');
const check = (condition, label) => { if (!condition) throw Error(label); };
const wait = async (predicate, label) => {
  for (let index = 0; index < 70; index++) {
    const value = predicate(); if (value) return value;
    await new Promise(resolve => setTimeout(resolve, 20));
  }
  throw Error(label);
};
const click = async title => (await wait(() => choose(title), 'Missing: ' + title)).click();
const lock = () => [...privacy].forEach(clear => clear());
const data = (token, expiresAtMs = Date.now() + 10_000) =>
  ({status:'ready',token,expiresAtMs,mode:'invisible',shareLastActivity:false});
flushSync(() => root.render(createElement(FriendsDeviceRoster, {
  profileId,
  list: async () => ({status:'ready',rosterHead,expiresAtMs:Date.now()+60_000,devices,canRevoke:false}),
  onClear: clear => { privacy.add(clear); return () => privacy.delete(clear); },
  presenceAssignment: {
    available: async id => { check(id === profileId, 'Wrong assignment authority scope'); return available; },
    apply: (...args) => new Promise(resolve => assignments.push({args,resolve})),
  },
  presenceReview: {
    available: async id => { check(id === profileId, 'Wrong availability scope'); return available; },
    preview: (...args) => new Promise(resolve => readers.push({args,resolve})),
    confirm: token => new Promise(resolve => approvals.push({token,resolve})),
    cancel: async token => { cancelled.push(token); },
  },
})));
async function exercise() {
  await click('Мои устройства Paw');
  await wait(() => visible(peer), 'Roster did not load');
  check(!choose('Проверить запрос статуса'), 'Non-author or stock-off review was shown');
  check(!choose('Назначить устройство для статуса'), 'Stock-off assignment was shown');
  lock();
  await wait(() => !visible(peer), 'Locked roster stayed visible');
  available = true;
  await click('Мои устройства Paw');
  await wait(() => choose('Проверить запрос статуса'), 'Author review missing');
  const designate = id => wait(() => [...document.querySelectorAll('button')].find(
    item => item.getAttribute('aria-label') === 'Назначить устройство для статуса ' + id), 'Assignment action missing');
  (await designate(peer)).click();
  const assignment = await wait(() => assignments[0], 'No focused assignment');
  check(JSON.stringify(assignment.args) === JSON.stringify([profileId,peer,rosterHead]), 'Assignment used another device or roster');
  assignment.resolve({status:'cancelled'});
  await wait(() => !(document.querySelector('[aria-label="Назначить устройство для статуса ' + localId + '"]')?.disabled), 'Assignment stayed busy');
  check(!visible('Назначение устройства для статуса сохранено.'), 'Cancelled assignment appeared saved');
  (await designate(localId)).click();
  const accepted = await wait(() => assignments[1], 'No local device assignment');
  check(JSON.stringify(accepted.args) === JSON.stringify([profileId,localId,rosterHead]), 'Wrong local-device assignment');
  accepted.resolve({status:'assigned',startsAtMs:Date.now(),expiresAtMs:Date.now()+10_000});
  await wait(() => visible('Назначение устройства для статуса сохранено.'), 'Assignment result missing');
  check(document.querySelectorAll('[aria-label^="Проверить запрос статуса"]').length === 1, 'Review opened for the local device');
  check(readers.length === 0 && !visible('Невидимый'), 'Status was disclosed before selecting a device');
  await click('Проверить запрос статуса');
  const first = await wait(() => readers[0], 'No initial review');
  check(JSON.stringify(first.args) === JSON.stringify([profileId,peer,rosterHead]), 'Preview opened a different device');
  lock();
  first.resolve(data('1'.repeat(32)));
  await wait(() => cancelled.includes('1'.repeat(32)), 'Late preview remained usable');
  check(!review() && !visible('Невидимый'), 'Privacy loss left a pending status visible');
  await click('Мои устройства Paw');
  await click('Проверить запрос статуса');
  (await wait(() => readers[1], 'No second review')).resolve(data('2'.repeat(32)));
  await wait(() => review()?.textContent.includes('Невидимый'), 'Requested mode missing');
  check(review().textContent.includes('Последняя активность будет скрыта.'), 'Reviewed activity policy missing');
  await click('Отмена');
  await wait(() => cancelled.includes('2'.repeat(32)), 'Cancel retained the preview');
  check(!review() && approvals.length === 0, 'Cancel applied a change');
  await click('Проверить запрос статуса');
  (await wait(() => readers[2], 'No third review')).resolve(data('3'.repeat(32)));
  await click('Подтвердить изменение статуса');
  const stale = await wait(() => approvals[0], 'No approval');
  check(stale.token === '3'.repeat(32), 'Approval did not submit the exact reviewed token');
  stale.resolve({status:'unavailable'});
  await wait(() => visible('Запрос статуса недоступен или устарел.'), 'Stale review status missing');
  check(!visible('Невидимый') && !choose('Подтвердить изменение статуса'), 'Stale mode or action stayed visible');
  await click('Закрыть');
  await click('Проверить запрос статуса');
  (await wait(() => readers[3], 'No fourth review')).resolve(data('4'.repeat(32)));
  await click('Подтвердить изменение статуса');
  (await wait(() => approvals[1], 'No exact approval')).resolve({status:'confirmed'});
  await wait(() => visible('Изменение статуса подтверждено.'), 'Confirmation result missing');
}
async function exerciseContactExpiry() {
  const originalNow = Date.now;
  const initial = originalNow();
  let now = initial;
  let reads = 0;
  let result = { status:'ready', presence:{mode:'available', lastActivityAtMs:initial-1000, expiresAtMs:initial+60_000} };
  const updates = new Set();
  const props = { peerId:peer, get:async () => { reads++; return result; }, share:async () => ({status:'unavailable'}),
    isCurrent:() => true, onClose:() => {}, onLocked:() => { throw Error('Unexpected lock'); },
    onChanged(callback) { updates.add(callback); return () => updates.delete(callback); } };
  const render = () => flushSync(() => root.render(createElement(FriendsPeerProfileDialog, props)));
  try {
    Date.now = () => now;
    render();
    await wait(() => visible('Готов общаться'), 'The valid pulse did not display');
    now = result.presence.expiresAtMs + 1;
    render();
    await wait(() => !visible('Готов общаться'), 'A rendered expired pulse stayed visible');
    now = initial + 1;
    render();
    check(reads === 1 && !visible('Готов общаться'), 'Clock rollback revived a retired cached pulse');

    for (const refresh of updates) refresh();
    await wait(() => reads === 2, 'The same-scope refresh did not run');
    await new Promise(resolve => setTimeout(resolve, 20));
    check(!visible('Готов общаться'), 'A repeated observation revived the retired pulse');

    result = { status:'ready', presence:{ mode:'away', lastActivityAtMs:null, expiresAtMs:initial+61_000 } };
    for (const refresh of updates) refresh();
    await wait(() => visible('Отошел'), 'A newer current pulse was also retired');
  } finally { Date.now = originalNow; }
}
function finish(text) {
  document.querySelector('#result').textContent = text;
  return fetch('/own-presence-review-result', { method:'POST', body:text });
}
exercise().then(exerciseContactExpiry).then(() => finish('PASS'), error => finish('FAIL: ' + error.message));
</script></body></html>`;

test('protected presence review stays scoped and expired contact pulses do not revive on clock rollback', {
  skip: !chromium && 'Set PAWTALK_CHROMIUM_EXE to an installed Chromium browser', timeout: 45_000,
}, async () => {
  const { createServer } = await import('vite');
  const directory = await mkdtemp(path.join(tmpdir(), 'pawtalk-own-presence-review-'));
  const finished = Promise.withResolvers();
  const server = await createServer({ configFile: path.join(app, 'vite.config.ts'), cacheDir: path.join(directory, 'cache'),
    server: { host: '127.0.0.1', port: 0, ws: false }, plugins: [{
      name: 'own-presence-review-renderer-fixture',
      configureServer(vite) {
        vite.middlewares.use((request, response, next) => {
          if (request.method === 'POST' && request.url === '/own-presence-review-result') {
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
