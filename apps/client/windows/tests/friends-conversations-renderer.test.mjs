import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { closeSync, openSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const chromium = process.env.PAWTALK_CHROMIUM_EXE;
const appDirectory = fileURLToPath(new URL('../', import.meta.url));
const fixturePath = '/friends-conversation-test.html';

const fixture = `<!doctype html><html lang="ru"><head><meta charset="UTF-8"></head>
<body><div id="root"></div><output id="test-result"></output>
<script type="module">
import { createElement } from 'react';
import { createRoot } from 'react-dom/client';
import { FriendsProfile, getFriendsProfileAccess } from '/src/FriendsProfile.tsx';
import { initializeLanguage } from '/src/i18n.ts';

const profileId = 'a'.repeat(64);
const peerId = 'b'.repeat(64);
const secondPeer = 'c'.repeat(64);
const listCursor = 'list-page-token';
const historyCursor = 'history-page-token';
const lists = [];
const reads = [];
const contacts = [];
const opens = [];
const resumes = [];
const requests = [];
const aliases = [];
const initializations = [];
const listeners = new Set();
function deferred(queue, args) {
  return new Promise(resolve => queue.push({ args, resolve }));
}
window.desktop = {
  getLanguage: async () => 'ru',
  getFriendsIdentity: async () => ({ profileId }),
  createFriendsIdentity: () => { throw new Error('Unexpected profile creation'); },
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
  .find(element => element.textContent.trim() === label && !element.disabled
    && element.getAttribute('aria-disabled') !== 'true');
const shown = text => (profile()?.textContent ?? '').includes(text);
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
  check(JSON.stringify(pending.args) === JSON.stringify(args), 'Unexpected request arguments at ' + index);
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
  await until(() => button(peerId) && button(secondPeer), 'IDs or prior list page lost');
  await click(peerId);
  (await request(reads,0,[peerId,null])).resolve({ status:'busy' });
  await click(labels.retry);
  (await request(reads,1,[peerId,null])).resolve(history('d','Synthetic newest message',historyCursor));
  await until(() => shown('Synthetic newest message'), 'History did not mount');
  await click(labels.more);
  (await request(reads,2,[peerId,historyCursor])).resolve(history('e','Synthetic older message'));
  await until(() => shown('Synthetic older message') && shown('Synthetic newest message'), 'History paging lost messages');
  await click(labels.back);
  (await request(lists,2,[null])).resolve(ready([peerId]));
  await until(() => button(peerId) && !shown('Synthetic newest message'), 'Back did not return to private list');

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
  await until(() => button(labels.open) === document.activeElement && !shown(peerId), 'Close retained the view or lost entry focus');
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
    && !shown(peerId), 'Terminal failure retained private data or lacked status');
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
  await until(() => button(secondPeer) && !shown(labels.setup), 'Successful setup did not load the list');

  await click(labels.close);
  await click(labels.open);
  (await request(lists,10,[null])).resolve({ status:'storage-uninitialized' });
  await click(labels.setup);
  const clearedSetup = await request(initializations,1,[]);
  for (const listener of listeners) listener();
  await until(() => button(labels.open)?.getAttribute('aria-expanded') === 'false', 'IPC clear retained setup');
  clearedSetup.resolve({ status:'initialized' });
  await delay(50);
  check(lists.length === 11 && initializations.length === 2 && !shown(secondPeer) && !shown(labels.setup)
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
    status: 'ready', rows: [{ peerId, alias: 'Private request injection', direction: 'incoming', expiresAtMs: expiry }],
    nextCursor: null,
  });
  await until(() => shown(peerId) && shown('Входящий запрос'), 'Pending request did not appear');
  check(!shown('Private request injection') && !button('Изменить псевдоним'), 'Requests revealed a private alias');
  await until(() => !shown(peerId) && shown('Активных запросов пока нет.'), 'Expired request stayed visible');
  window.dispatchEvent(new Event('blur'));
  await click('Обновить список');
  const late = await request(requests, 2, [null]);
  for (const listener of listeners) listener();
  late.resolve({
    status: 'ready', rows: [{ peerId: secondPeer, direction: 'outgoing', expiresAtMs: Date.now() + 60_000 }], nextCursor: null,
  });
  await until(() => button('Обновить список'), 'Directory invalidation did not clear the view');
  check(!shown(secondPeer), 'An invalidated directory response appeared');

  window.desktop.listFriendsContacts = cursor => deferred(contacts, [cursor]);
  window.desktop.openFriendsConversation = (...args) => deferred(opens, args);
  window.desktop.resumeFriendsConversation = (...args) => deferred(resumes, args);
  function showPage(page) {
    root.render(createElement(FriendsProfile, {
      ...getFriendsProfileAccess(), page, onCreated() { throw new Error('Unexpected profile creation'); },
    }));
  }
  const directoryPage = peer => ({ status:'ready', rows:[{ peerId:peer }], nextCursor:null });
  showPage('friends');
  const initialResume = await request(resumes, 0, []);
  check(contacts.length === 0, 'Directory read competed with resume');
  initialResume.resolve({ status:'none' });
  (await request(contacts, 0, [null])).resolve(directoryPage(peerId));
  await click(peerId);
  (await request(opens, 0, [peerId, null])).resolve({ status:'ready', peerId, nextCursor:null, items:[] });
  await until(() => shown('Сохранённых входящих сообщений пока нет.') && button('Друзья'),
    'Confirmed contact did not open empty protected history');
  check(document.activeElement?.textContent === 'Входящие сообщения' && !button(labels.open),
    'Conversation did not receive heading focus or left the archive button visible');
  await click('Друзья');
  (await request(contacts, 1, [null])).resolve(directoryPage(peerId));
  await until(() => button(peerId) && !shown('Входящие сообщения'), 'Back did not restore the Friends list');
  check(resumes.length === 1, 'Returning to the list unexpectedly resumed history');

  showPage('profile');
  await until(() => shown('Личный профиль PawTalk'), 'Profile navigation did not leave Friends');
  showPage('friends');
  (await request(resumes, 1, [])).resolve({ ...history('f','Synthetic resumed private message', historyCursor), peerId });
  await until(() => shown('Synthetic resumed private message'), 'New Friends entry did not restore the latest conversation');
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
  async function enterConfirmed(alias) {
    showPage('profile');
    await until(() => shown('Личный профиль PawTalk'), 'Previous private view did not unmount');
    const resumeIndex = resumes.length;
    const listIndex = contacts.length;
    showPage('friends');
    (await request(resumes, resumeIndex, [])).resolve({ status:'none' });
    (await request(contacts, listIndex, [null])).resolve({
      status:'ready', rows:[{ peerId, ...(alias === undefined ? {} : { alias }) }], nextCursor:null,
    });
    const choice = alias ?? peerId;
    await until(() => button(choice) && shown(peerId), 'Confirmed list did not show the alias and full public ID');
    const openIndex = opens.length;
    await click(choice);
    (await request(opens, openIndex, [peerId, null])).resolve({
      status:'ready', peerId, ...(alias === undefined ? {} : { alias }), nextCursor:null, items:[],
    });
    await until(() => button(editorLabel) && shown(peerId), 'Confirmed conversation lost the edit action or full public ID');
    if (alias !== undefined) check(shown(alias), 'Confirmed conversation did not show its private alias');
  }

  await enterConfirmed(originalAlias);
  const field = await beginAliasEdit();
  check(field.value === originalAlias, 'Editor did not open with the selected contact alias');
  const updatedAlias = 'Private renamed contact';
  enterAlias(field, updatedAlias);
  (await saveAlias(0, updatedAlias)).resolve({ status:'updated', alias:updatedAlias });
  await until(() => !dialog() && shown(updatedAlias) && shown(peerId), 'Successful alias edit did not refresh the conversation');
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
  check(JSON.stringify(Object.entries(localStorage)) === persisted, 'Private data was persisted by the renderer');
}

const result = document.getElementById('test-result');
run().then(() => { result.textContent = 'FRIENDS_RENDERER_PASS'; }, error => {
  result.textContent = 'FRIENDS_RENDERER_FAIL: ' + error.message;
});
</script></body></html>`;

test('Friends renderer only shows current list and addressed history while open', {
  skip: chromium ? false : 'Set PAWTALK_CHROMIUM_EXE to an installed Chromium browser', timeout: 55_000,
}, async () => {
  const { createServer } = await import('vite');
  const artifactDirectory = path.resolve(appDirectory, '../../../plans/friends-dm/renderer-probe');
  await mkdir(artifactDirectory, { recursive: true });
  const directory = await mkdtemp(path.join(artifactDirectory, 'friends-'));
  assert.equal(path.dirname(directory), artifactDirectory);
  const stdout = path.join(directory, 'dom.log');
  const stderr = path.join(directory, 'browser.log');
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
  try {
    await server.listen(0);
    const { port } = server.httpServer.address();
    const outputFile = openSync(stdout, 'w');
    const errorFile = openSync(stderr, 'w');
    let child;
    try {
      child = spawn(chromium, [
        '--headless=new', '--disable-gpu', '--disable-background-networking', '--disable-sync',
        '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--no-proxy-server',
        '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
        `--user-data-dir=${path.join(directory, 'browser-profile')}`, '--dump-dom', '--virtual-time-budget=25000',
        `http://127.0.0.1:${port}${fixturePath}`,
      ], { cwd: appDirectory, windowsHide: true, stdio: ['ignore', outputFile, errorFile] });
    } finally {
      closeSync(outputFile);
      closeSync(errorFile);
    }
    const exit = await new Promise((resolve, reject) => {
      const deadline = setTimeout(() => { child.kill(); reject(new Error(`Browser timed out: ${stderr}`)); }, 40_000);
      child.once('error', error => { clearTimeout(deadline); reject(error); });
      child.once('exit', code => { clearTimeout(deadline); resolve(code); });
    });
    assert.equal(exit, 0, `Chromium output: ${stderr}`);
    const dom = await readFile(stdout, 'utf8');
    const result = dom.match(/<output id="test-result">([^<]*)<\/output>/)?.[1];
    assert.equal(result, 'FRIENDS_RENDERER_PASS', `Fixture DOM: ${stdout}`);
    passed = true;
  } finally {
    await server.close();
    if (passed) await rm(directory, { recursive: true, force: true, maxRetries: 4 });
  }
});
