'use strict';

const assert = require('node:assert/strict');
const { createHash, randomBytes } = require('node:crypto');
const fs = require('node:fs/promises');
const { mkdtempSync } = require('node:fs');
const path = require('node:path');
const { app, BrowserWindow, ipcMain, safeStorage } = require('electron');
const { animatedGIF, dictionaryGIF } = require('./fixtures/friends-local-gif.cjs');
const { maxLocalFriendsGIFBytes } = require('../../../../shared/friends-local-gif.mjs');
const { openDMTransactionalState } = require('../electron/dm-transactional-state.cjs');
const { DMStorageKeyProvider } = require('../electron/dm-storage-keys.cjs');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
const { friendsProfileIdForRoot } = require('../electron/friends-root-public.cjs');
const { createFriendsHistoryService, registerFriendsHistoryIPC } = require('../electron/friends-history-service.cjs');
const { friendsFileAAD, buildFriendsFileManifest } = require('../electron/friends-file-manifest.cjs');
const { sealFriendsFile } = require('../electron/friends-file-crypto.cjs');
const { encodeDMFileEnvelope } = require('../electron/dm-file-envelope.cjs');
const { createDMIncomingFileReceiver } = require('../electron/dm-incoming-file.cjs');
const { persistReceivedFriendsFile, previewReceivedFriendsFile, saveReceivedFriendsFile } = require('../electron/friends-received-file-store.cjs');

const id = () => randomBytes(32).toString('hex');
const profileId = id();
const deviceId = id();
const peerRoot = Buffer.alloc(32, 7).toString('base64url');
const peerId = friendsProfileIdForRoot(peerRoot);
const root = mkdtempSync(path.join(app.getPath('temp'), 'pt-gif-preview-'));
const media = path.join(root, 'media');
const exported = path.join(root, 'export.gif');
const client = path.resolve(__dirname, '..');
const rendererPath = '/friends-gif-preview-fixture.html';
const asScript = value => JSON.stringify(value);
const valid = animatedGIF();
const dictionary = dictionaryGIF();

app.setPath('userData', path.join(root, 'electron'));
app.setPath('sessionData', path.join(root, 'electron'));
app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');

// The fixture supplies the already authenticated envelope and exact downloaded
// ciphertext. The protected inbox commits the same manifest/file records as an
// ordinary authenticated attachment before the renderer ever opens history.
async function seedIncoming(storage, payload, originalName) {
  const address = { senderProfileId: peerId, senderDeviceId: id(), recipientProfileId: profileId, recipientDeviceId: deviceId, envelopeId: id() };
  const file = { fileId: id(), messageId: id(), originProfileId: peerId, originDeviceId: address.senderDeviceId,
    originAuthorization: id(), peerProfileId: profileId, plaintextBytes: payload.length, kind: 'file',
    mediaType: 'application/octet-stream', originalName };
  const noncePath = path.join(root, file.fileId + '.staging');
  const handle = await fs.open(noncePath, 'wx+');
  const source = { async stat() { return { isFile: () => true, size: payload.length }; },
    async read(target, offset, length, position) { return { bytesRead: payload.copy(target, offset, position, position + length) }; } };
  let manifest;
  try {
    const sealed = await sealFriendsFile(source, handle, { plaintextBytes: payload.length, aad: friendsFileAAD(file) });
    try { manifest = buildFriendsFileManifest(file, sealed); }
    finally { sealed.key.fill(0); }
  } finally { await handle.close(); }
  const sealed = await fs.readFile(noncePath);
  await fs.unlink(noncePath);
  const reference = { relayId: id(), generationId: id(), objectId: id(), routeRevision: 1, expiresAtMs: Date.now() + 180_000 };
  const recipientAuthorization = id();
  const bytes = encodeDMFileEnvelope(address, manifest, { reference, recipientAuthorization });
  const packetDigest = createHash('sha256').update(bytes).digest('hex');
  const historyStorage = storage.delivery(() => ({ async encryptReceipt() { return Buffer.from('local fixture receipt'); } }));
  const receiver = createDMIncomingFileReceiver({ storage: historyStorage, address, ...reference,
    originAuthorization: file.originAuthorization, recipientAuthorization, requireCurrent: () => true,
    resolveReference: objectId => { assert.equal(objectId, reference.objectId); return reference; },
    persist: input => persistReceivedFriendsFile({ directory: media, ...input,
      async download({ offset, ciphertextBytes, consume }) {
        assert.equal(ciphertextBytes, sealed.length);
        await consume(sealed.subarray(offset));
      },
    }),
  });
  await historyStorage.transaction(tx => receiver.stage(tx, address, bytes, packetDigest));
  assert.ok((await receiver.finish(packetDigest)).receipt);
  return { peerId, messageId: file.messageId };
}

app.whenReady().then(async () => {
  const native = require(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE);
  const keyProvider = new DMStorageKeyProvider({ root: path.join(root, 'messenger'), safeStorage });
  const store = await openDMTransactionalState({ keyProvider, native, profileId, initialize: true });
  const { createServer } = await import('vite');
  let win;
  let vite;
  let history;
  let live = true;
  let previewCalls = 0;
  const locals = [];
  let pageURL;
  try {
    const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
    assert.equal(await pairs.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu',
      pair: { localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0,
        revision: 1, changedAtMs: 60, friendSinceMs: 60, requests: [{ requestId: id(), requestDigest: id(),
          senderProfileId: peerId, recipientProfileId: profileId, issuedAtMs: 40, expiresAtMs: 500, status: 'accepted' }] },
    }), true);
    await fs.mkdir(media);
    locals.push(await seedIncoming(store, valid, 'animation.gif'));
    locals.push(await seedIncoming(store, dictionary, 'dictionary.gif'));
    locals.push(await seedIncoming(store, valid.subarray(0, -1), 'broken.gif'));
    locals.push(await seedIncoming(store, Buffer.alloc(maxLocalFriendsGIFBytes + 1), 'oversized.gif'));
    history = createFriendsHistoryService({ readIdentity: async () => ({ profileId }), openStore: async () => store,
      mayRead: () => live, now: () => 100,
      attachmentFiles: { directory: () => media, pick: () => exported, save: saveReceivedFriendsFile,
        preview: input => { previewCalls++; return previewReceivedFriendsFile(input); } },
    });
    ipcMain.handle('language-get', () => 'ru');
    registerFriendsHistoryIPC({ ipcMain, history, authorized(event) {
      assert.equal(event.sender, win.webContents);
      assert.equal(event.senderFrame, win.webContents.mainFrame);
      assert.equal(event.senderFrame.url, pageURL);
    }, captureAttachmentDocument: event => ({ confirm: () => live && event.senderFrame === win.webContents.mainFrame && event.senderFrame.url === pageURL }) });
    const html = `<!doctype html><meta charset="utf-8"><div id="root"></div><script type="module">
      import { createElement } from 'react';
      import { createRoot } from 'react-dom/client';
      import { FriendsConversations } from '/src/FriendsConversations.tsx';
      import { initializeLanguage } from '/src/i18n.ts';
      await initializeLanguage('ru');
      Object.defineProperty(document, 'hasFocus', { value: () => true });
      Object.defineProperty(document, 'hidden', { value: false });
      const { desktop } = window;
      const props = { list: desktop.listFriendsConversations, read: desktop.readFriendsHistory, open: desktop.openFriendsConversation,
        previewAttachment: desktop.previewFriendsAttachment, saveAttachment: desktop.saveFriendsAttachment,
        acceptedPeer: ${asScript(peerId)}, onClear: desktop.onFriendsHistoryCleared, runConversationOperation: operation => operation() };
      createRoot(document.querySelector('#root')).render(createElement(FriendsConversations, props));
    </script>`;
    vite = await createServer({ configFile: path.join(client, 'vite.config.ts'), cacheDir: path.join(root, 'vite'),
      server: { host: '127.0.0.1', port: 0, strictPort: true, ws: false }, plugins: [{
        name: 'friends-gif-renderer-fixture', configureServer(server) {
          server.middlewares.use((request, response, next) => {
            if (request.url !== rendererPath) return next();
            server.transformIndexHtml(rendererPath, html).then(result => {
              response.setHeader('Content-Type', 'text/html; charset=utf-8');
              response.end(result);
            }).catch(next);
          });
        },
      }],
    });
    await vite.listen();
    pageURL = `http://127.0.0.1:${vite.httpServer.address().port}${rendererPath}`;
    win = new BrowserWindow({ show: false, webPreferences: { preload: path.join(client, 'electron/preload.cjs'),
      sandbox: true, contextIsolation: true, nodeIntegration: false, backgroundThrottling: false } });
    await win.loadURL(pageURL);
    const run = script => win.webContents.executeJavaScript(script);
    await run(`
      window.waitFor = async function (read) {
        for (let attempt = 0; attempt < 160; attempt++) {
          const value = read();
          if (value) return value;
          await new Promise(resolve => setTimeout(resolve, 30));
        }
        throw new Error('UI state timeout: ' + document.body.innerText);
      };
      window.row = (name) => [...document.querySelectorAll('li')].find(row => row.querySelector('bdi')?.textContent === name);
      window.button = (scope, label) => [...(scope?.querySelectorAll('button') ?? [])].find(button => button.textContent.trim() === label);
      window.clickButton = (scope, label) => {
        const selected = button(scope, label);
        if (!selected) throw new Error('Missing button ' + label + ': ' + (scope?.innerText ?? document.body.innerText));
        selected.click();
      };
      true;
    `);
    await run("waitFor(() => row('animation.gif')?.textContent && true)");
    assert.equal(previewCalls, 0, 'loading the conversation does not open GIFs');
    assert.equal(await run("!!button(row('oversized.gif'), 'Предпросмотр')"), false);
    const probe = name => run(`(async () => {
      clickButton(row(${asScript(name)}), 'Предпросмотр');
      const image = await waitFor(() => {
        const image = window.row(${asScript(name)})?.querySelector('img.friends-attachment-preview');
        return image?.complete && image.naturalWidth ? image : undefined;
      });
      return { src: image.src, width: image.naturalWidth, height: image.naturalHeight };
    })()`);
    const first = await probe('animation.gif');
    assert.ok(first.src.startsWith('blob:'));
    assert.deepEqual({ width: first.width, height: first.height }, { width: 1, height: 1 });
    const second = await probe('dictionary.gif');
    assert.deepEqual({ width: second.width, height: second.height }, { width: 100, height: 50 });
    const revoked = src => run(`fetch(${asScript(src)}).then(() => false, () => true)`);
    assert.equal(await revoked(first.src), true);
    await run(`(async () => {
      clickButton(document.querySelector('.friends-conversations-actions'), 'Закрыть');
      await waitFor(() => !document.querySelector('img.friends-attachment-preview'));
      clickButton(document, 'Личные диалоги');
      const peer = await waitFor(() => button(document, ${asScript(peerId)}));
      peer.click();
      await waitFor(() => row('animation.gif'));
      return true;
    })()`);
    assert.equal(await revoked(second.src), true);
    await run(`(async () => {
      clickButton(row('broken.gif'), 'Предпросмотр');
      await waitFor(() => row('broken.gif').querySelector('[role=alert]'));
      return true;
    })()`);
    assert.deepEqual(await run(`window.desktop.previewFriendsAttachment(${asScript(locals[3])})`), { status: 'unavailable' });
    await run(`(async () => {
      clickButton(row('animation.gif'), 'Сохранить файл');
      await waitFor(() => !button(row('animation.gif'), 'Сохранить файл')?.hasAttribute('aria-disabled'));
      return true;
    })()`);
    for (let attempt = 0; attempt < 160; attempt++) {
      if (await fs.stat(exported).then(() => true, () => false)) break;
      await new Promise(resolve => setTimeout(resolve, 30));
    }
    assert.deepEqual(await fs.readFile(exported), valid);
    const third = await probe('animation.gif');
    live = false;
    await history.invalidate();
    win.webContents.send('friends-history-cleared');
    await run("waitFor(() => !document.querySelector('img.friends-attachment-preview'))");
    assert.equal(await revoked(third.src), true);
    assert.deepEqual(await run(`window.desktop.previewFriendsAttachment(${asScript(locals[0])})`), { status: 'locked' });
    const names = await fs.readdir(media);
    assert.equal(names.length, 4);
    assert.ok(names.every(name => /^received-[a-f0-9]{64}\.sealed$/.test(name)));
    console.log('PASS Windows Electron GIF playback on guarded Paw IPC, exact Save As, navigation and lock URL revocation, rejection of malformed and oversized GIF.');
  } finally {
    if (win && !win.isDestroyed()) win.destroy();
    await history?.invalidate();
    await store.close();
    await vite?.close();
  }
  app.exit(0);
}).catch(error => {
  console.error(error);
  app.exit(1);
});

setTimeout(() => {
  console.error('Friends local GIF qualification timed out');
  app.exit(1);
}, 35_000).unref();
