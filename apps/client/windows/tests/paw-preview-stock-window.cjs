'use strict';

// Test-only ordinary Paw Main/preload/renderer window over a disposable,
// already authenticated SQLCipher history profile.
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { existsSync, readFileSync, writeFileSync } = require('node:fs');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { app, clipboard, dialog, powerMonitor, safeStorage } = require('electron');
const { CredentialStore } = require('../electron/credentials.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');

async function main() {
  const control = process.env.PAWTALK_PREVIEW_STOCK_CONTROL;
  assert.ok(path.isAbsolute(control));
  const { home, role, ownProfileId, ownDeviceId, peerProfileId, messageId, previewDigest, previewSize, seed, liveSender } = JSON.parse(readFileSync(0, 'utf8'));
  assert.ok(role === 'sender' || role === 'qualified');
  for (const value of [ownProfileId, ownDeviceId, peerProfileId, messageId]) assert.match(value, /^[0-9a-f]{64}$/);
  assert.ok(path.isAbsolute(home));
  app.setPath('userData', home);
  app.disableHardwareAcceleration();
  app.commandLine.appendSwitch('disable-background-networking');
  app.commandLine.appendSwitch('disable-gpu-shader-disk-cache');
  delete process.env.PAWTALK_DEV_URL;
  process.argv.push('--smoke', '--offscreen-smoke');
  writeFileSync(path.join(home, 'language.json'), '{"language":"ru"}');
  writeFileSync(path.join(home, 'update-settings.json'), '{"enabled":false}');
  const idle = powerMonitor.getSystemIdleState;
  powerMonitor.getSystemIdleState = () => 'active';
  clipboard.readText = clipboard.writeText = () => assert.fail('Disposable stock window must not touch the desktop clipboard');
  if (liveSender) {
    assert.equal(role, 'sender');
    assert.ok(path.isAbsolute(liveSender.sourcePath));
    assert.match(liveSender.recipientDeviceId, /^[0-9a-f]{64}$/);
    const originalPicker = dialog.showOpenDialog;
    dialog.showOpenDialog = async (_window, settings) => {
      assert.ok(JSON.stringify(settings.properties) === JSON.stringify(['openFile']) ||
        JSON.stringify(settings.properties) === JSON.stringify(['openFile', 'multiSelections']));
      return { canceled: false, filePaths: [liveSender.sourcePath] };
    };
    app.once('before-quit', () => { dialog.showOpenDialog = originalPicker; });
  }
  await app.whenReady();
  assert.equal(await safeStorage.isAsyncEncryptionAvailable(), true);
  const credentials = new CredentialStore(path.join(home, 'credentials'), {
    isEncryptionAvailable: () => safeStorage.isAsyncEncryptionAvailable(),
    encryptString: value => safeStorage.encryptStringAsync(value),
    decryptString: async bytes => (await safeStorage.decryptStringAsync(bytes)).result,
  });
  const root = Buffer.from(seed.rootKey, 'base64');
  const device = Buffer.from(seed.deviceKey, 'base64');
  const key = Buffer.from(seed.storageKey, 'base64url');
  try {
    assert.equal(key.length, 32);
    const fixtureNativePath = path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE);
    const stockNativePath = path.join(__dirname, '../native/dm-storage/build/Release/pawtalk_dm_storage.node');
    assert.ok(existsSync(stockNativePath), 'Stock Paw development Client lacks its native SQLCipher module');
    assert.equal(createHash('sha256').update(readFileSync(stockNativePath)).digest('hex'),
      createHash('sha256').update(readFileSync(fixtureNativePath)).digest('hex'),
      'Stock Paw and the fixture must load the same native SQLCipher bytes');
    const native = require(fixtureNativePath);
    const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
    const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
    const copied = new DMTransactionalState(native.open(path.join(home, 'messenger', ownProfileId, 'messenger.db'), key, 'open'), ownProfileId);
    try {
      const stored = await new FriendsPairStore({ storage: copied, localProfileId: ownProfileId })
        .readPair(ownProfileId, peerProfileId);
      console.error('PREVIEW_STOCK_COPIED_PAIR ' + JSON.stringify({ role, peerId: peerProfileId,
        friendSinceMs: stored.pair?.friendSinceMs ?? null, blocked: stored.pair?.blocked ?? null,
        revision: stored.pair?.revision ?? null }));
      assert.ok(stored.pair?.friendSinceMs > 0 && stored.pair?.blocked === false,
        'Copied stock SQLCipher lacks the exact confirmed friendship');
    } finally { await copied.close(); }
    await credentials.save('pawtalk:friends:root:v1', root.toString('base64url'));
    await credentials.save('pawtalk:friends:device:v1:' + ownProfileId,
      JSON.stringify({ version: 1, profileId: ownProfileId, privateKey: device.toString('base64url') }));
    const identity = new FriendsIdentity(credentials);
    assert.equal((await identity.get()).profileId, ownProfileId);
    assert.equal((await new FriendsDeviceIdentity({ credentials, friendsIdentity: identity }).get(ownProfileId)).deviceId, ownDeviceId);
    const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
    assert.equal((await rosters.observe({ localProfileId: ownProfileId, pinnedRoot: seed.ownRoster.root,
      proof: seed.ownRoster, nowMs: Date.now() })).decision, 'accepted');
    assert.equal((await rosters.observe({ localProfileId: ownProfileId, pinnedRoot: seed.peerRoster.root,
      proof: seed.peerRoster, nowMs: Date.now() })).decision, 'accepted');
    const plain = JSON.stringify({ version: 1, profileId: ownProfileId, key: key.toString('base64url') });
    const wrapped = await safeStorage.encryptStringAsync(plain);
    assert.equal((await safeStorage.decryptStringAsync(wrapped)).result, plain);
    writeFileSync(path.join(home, 'messenger', ownProfileId, 'storage.key'), wrapped, { flag: 'wx', flush: true });
  } finally { root.fill(0); device.fill(0); key.fill(0); seed.rootKey = seed.deviceKey = seed.storageKey = null; }
  const loaded = new Promise(resolve => app.once('browser-window-created', (_event, window) =>
    window.webContents.once('did-finish-load', () => resolve(window))));
  let stockRouteReady = false;
  if (liveSender) {
    const direct = require('../electron/friends-native-direct-messaging.cjs');
    const original = direct.createNativeFriendsDirectMessaging;
    direct.createNativeFriendsDirectMessaging = options => {
      const messaging = original(options);
      const consent = messaging.acceptedConsent;
      return Object.freeze({ ...messaging, acceptedConsent: Object.freeze({ ...consent,
        async onActiveSnapshot(input) {
          const result = await consent.onActiveSnapshot(input);
          if (input.snapshot?.context?.peerProfileId === peerProfileId && result === true) stockRouteReady = true;
          return result;
        } }) });
    };
  }
  const main = require('../electron/main.cjs');
  if (liveSender) {
    const api = require(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE);
    const { relay } = liveSender;
    const approvedOrigin = 'https://preview-alternate.pawtalk.net';
    main.configureDevelopmentFriendsMessaging({ firstContactRequests: { nativeSignal: {
      api, policy: 'community-members', maximumRequests: 8, directTextTTL: 15_000,
      openTLS: fixtureTLS(relay, approvedOrigin, relay.expected.fingerprint, { pinOnly: true }),
      attachments: { fileTTL: 60_000, relayGalleryCapability: true, previewQualification: true,
        supportsPeer: scope => scope.localProfileId === ownProfileId && scope.localDeviceId === ownDeviceId &&
          scope.peerProfileId === peerProfileId && scope.peerDeviceId === liveSender.recipientDeviceId },
    } } });
  }
  const window = await Promise.race([loaded, delay(8_000).then(() => assert.fail('Stock Paw window did not load'))]);
  let focused = true;
  try {
    window.isVisible = () => true;
    window.isFocused = () => focused;
    window.webContents.debugger.attach('1.3');
    await window.webContents.debugger.sendCommand('Emulation.setFocusEmulationEnabled', { enabled: true });
    window.emit('focus');
    const run = script => window.webContents.executeJavaScript(script);
    assert.deepEqual([app.isPackaged, window.webContents.getLastWebPreferences().sandbox,
      window.webContents.getLastWebPreferences().contextIsolation, window.webContents.getLastWebPreferences().nodeIntegration],
    [false, true, true, false]);
    await run('localStorage.setItem("pawtalk.onboarding","complete"); localStorage.setItem("pawtalk.nickname","Preview QA");');
    const reloaded = new Promise(resolve => window.webContents.once('did-finish-load', resolve));
    window.reload();
    await reloaded;
    async function until(expression, label, timeout = 12_000) {
      const deadline = Date.now() + timeout;
      while (Date.now() < deadline) {
        if (await run('Boolean(' + expression + ')')) return;
        await delay(50);
      }
      const view = await run('({text:document.querySelector(".friends-workspace")?.innerText.slice(0,500),' +
        'peer:document.querySelector(".friends-conversations-peer")?.textContent,' +
        'rows:[...document.querySelectorAll(".friends-directory-conversation")].map(el=>el.getAttribute("aria-label"))})');
      const ipc = await run(`(async () => {
        const safe = async action => { try { return await action(); } catch (error) { return { error: String(error) }; } };
        return { access: await safe(() => window.desktop.getFriendsSystemAccess()),
          contacts: await safe(() => window.desktop.listFriendsContacts()),
          conversations: await safe(() => window.desktop.listFriendsConversations()),
          relationship: await safe(() => window.desktop.getFriendsRelationship(${JSON.stringify(peerProfileId)})) };
      })()`);
      throw new Error(label + ' ' + JSON.stringify({ view, ipc }));
    }
    const select = selector => 'document.querySelector(' + JSON.stringify(selector) + ')';
    await until('document.hasFocus() && !document.hidden', 'Stock Paw did not gain foreground');
    assert.equal((await run('window.desktop.getFriendsIdentity()')).profileId, ownProfileId);
    await until(select('.member-home'), 'Stock Paw home missing');
    await run(select('.member-home') + '.click(); true');
    await until(select('.friends-nav-friends'), 'Stock Friends navigation missing');
    await run(select('.friends-nav-friends') + '.click(); true');
    const currentPeer = select('.friends-conversations-peer') + '?.textContent?.trim() === ' + JSON.stringify(peerProfileId);
    const conversation = '[...document.querySelectorAll(".friends-directory-conversation")].find(el=>el.getAttribute("aria-label")===' +
      JSON.stringify(peerProfileId) + ')';
    await until('(' + currentPeer + ') || (' + conversation + ')',
      'Exact peer ' + peerProfileId + ' missing in stock Friends list');
    if (!await run(currentPeer)) await run('(' + conversation + ').click(); true');
    await until(currentPeer, 'Stock Paw opened the wrong peer');
    if (liveSender) {
      const deadline = Date.now() + 15_000;
      while (!stockRouteReady && Date.now() < deadline) await delay(50);
      assert.equal(stockRouteReady, true, 'Stock Main did not install the verified active consent route');
      await until(select('.chat-attach') + ' && ' + select('.chat-attach') + '.getClientRects().length',
        'Stock Paw attachment control unavailable', 18_000);
      await run(select('.chat-attach') + '.click(); true');
      await until('document.querySelector(".friends-workspace")?.innerText.includes("Файл добавлен в очередь.")',
        'Stock Paw did not queue selected file', 18_000);
    }
    if (role === 'qualified') {
      assert.deepEqual(previewSize === undefined ? [96, 64] : previewSize,
        previewSize?.[0] === 288 ? [288, 162] : [96, 64]);
      const [expectedWidth, expectedHeight] = previewSize ?? [96, 64];
      const row = '[...document.querySelectorAll(".friends-conversations-messages li")].find(el=>el.id.endsWith(' +
        JSON.stringify('-incoming:' + messageId) + '))';
      await until(row, 'Exact authenticated file missing from stock timeline');
      await until('[...document.querySelectorAll("button")].some(el=>el.textContent.trim()==="Миниатюры фото и видео")',
        'Pending preview control missing');
      await run('(()=>{const button=[...document.querySelectorAll("button")].find(el=>el.textContent.trim()==="Миниатюры фото и видео");' +
        'if(button.getAttribute("aria-pressed")!=="true") button.click(); return true})()');
      await until('(' + row + ')?.querySelector("img.friends-attachment-thumbnail")?.naturalWidth === ' + expectedWidth,
        'Stock Paw did not render the pending JPEG thumbnail');
      const image = await run('(()=>{const img=(' + row + ').querySelector("img.friends-attachment-thumbnail");' +
        'return {width:img.naturalWidth,height:img.naturalHeight,complete:img.complete,src:img.currentSrc}})()');
      assert.deepEqual({ width: image.width, height: image.height, complete: image.complete },
        { width: expectedWidth, height: expectedHeight, complete: true });
      assert.ok(image.src.startsWith('data:image/jpeg;base64,'));
      assert.equal(createHash('sha256').update(Buffer.from(image.src.slice('data:image/jpeg;base64,'.length), 'base64')).digest('hex'),
        previewDigest, 'Stock renderer must show the exact authenticated pending JPEG');
    }
    process.stdout.write('PAW_PREVIEW_STOCK_' + role.toUpperCase() + (liveSender ? '_SENT' : '_READY') + '\n');
    while (!existsSync(control + '.close')) await delay(50);
  } finally {
    focused = false;
    window.emit('blur');
    powerMonitor.getSystemIdleState = idle;
  }
}
main().then(() => app.quit()).catch(error => process.stderr.write(error.stack + '\n', () => app.exit(1)));
