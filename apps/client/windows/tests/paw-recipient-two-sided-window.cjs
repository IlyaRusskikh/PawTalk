'use strict';

const assert = require('node:assert/strict');
const { existsSync, readFileSync, writeFileSync } = require('node:fs');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { app, clipboard, powerMonitor, safeStorage } = require('electron');
const { CredentialStore } = require('../electron/credentials.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { createNativeFriendsRequestActions } = require('../electron/friends-native-request-actions.cjs');
const { fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');

const osIdle = powerMonitor.getSystemIdleState;

async function execute() {
  const control = process.env.PAWTALK_TWO_SIDED_WINDOW_CONTROL;
  assert.ok(path.isAbsolute(control));
  const scope = JSON.parse(readFileSync(0, 'utf8'));
  const { mode, partyProfileDirectory, peerProfileId, peerDeviceId, ownProfileId, ownDeviceId,
    text, historyMessageId, expectedPresenceAtMs, tls } = scope;
  assert.ok(mode === 'accept' || mode === 'read' || mode === 'presence');
  assert.match(peerProfileId, /^[0-9a-f]{64}$/);
  assert.match(peerDeviceId, /^[0-9a-f]{64}$/);
  assert.match(ownProfileId, /^[0-9a-f]{64}$/);
  assert.match(ownDeviceId, /^[0-9a-f]{64}$/);
  app.setPath('userData', partyProfileDirectory);
  app.disableHardwareAcceleration();
  app.commandLine.appendSwitch('disable-background-networking');
  app.commandLine.appendSwitch('disable-gpu-shader-disk-cache');
  delete process.env.PAWTALK_DEV_URL;
  process.argv.push('--smoke', '--offscreen-smoke');
  writeFileSync(path.join(partyProfileDirectory, 'language.json'), '{"language":"ru"}');
  writeFileSync(path.join(partyProfileDirectory, 'update-settings.json'), '{"enabled":false}');
  powerMonitor.getSystemIdleState = () => 'active';
  clipboard.readText = clipboard.writeText = () => assert.fail('User desktop clipboard must stay isolated');
  if (mode === 'accept') {
    // All values were provisioned by this disposable Go fixture. Wrap the
    // recipient's copies in its own real Electron secure-storage context.
    await app.whenReady();
    assert.equal(await safeStorage.isAsyncEncryptionAvailable(),true);
    const credentials = new CredentialStore(path.join(partyProfileDirectory,'credentials'),{
      isEncryptionAvailable: () => safeStorage.isAsyncEncryptionAvailable(),
      encryptString: value => safeStorage.encryptStringAsync(value),
      decryptString: async bytes => (await safeStorage.decryptStringAsync(bytes)).result,
    });
    const root = Buffer.from(scope.seed.rootKey,'base64');
    const device = Buffer.from(scope.seed.deviceKey,'base64');
    const key = Buffer.from(scope.seed.storageKey,'base64url');
    try {
      assert.equal(key.length,32);
      await credentials.save('pawtalk:friends:root:v1',root.toString('base64url'));
      await credentials.save('pawtalk:friends:device:v1:'+ownProfileId,JSON.stringify({
        version:1,profileId:ownProfileId,privateKey:device.toString('base64url'),
      }));
      const identity = await new FriendsIdentity(credentials).get();
      assert.equal(identity.profileId,ownProfileId);
      assert.equal((await new FriendsDeviceIdentity({credentials,friendsIdentity:new FriendsIdentity(credentials)}).get(ownProfileId)).deviceId,ownDeviceId);
      const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
      assert.equal((await rosters.observe({localProfileId:ownProfileId,pinnedRoot:identity.profileKey,proof:scope.seed.roster,nowMs:Date.now()})).decision,'accepted');
      assert.equal((await rosters.observe({localProfileId:ownProfileId,pinnedRoot:scope.seed.peerRoot,
        proof:scope.seed.peerProof,nowMs:Date.now()})).decision,'accepted');
      assert.ok(await rosters.readCurrentDevice({localProfileId:ownProfileId,pinnedRoot:scope.seed.peerRoot,
        proof:scope.seed.peerProof,deviceId:peerDeviceId,nowMs:Date.now()}));
      const plain = JSON.stringify({version:1,profileId:ownProfileId,key:key.toString('base64url')});
      const encoded=await safeStorage.encryptStringAsync(plain);
      const restored = await safeStorage.decryptStringAsync(encoded);
      assert.equal(restored.result,plain);
      assert.equal(restored.shouldReEncrypt,false);
      writeFileSync(path.join(partyProfileDirectory,'messenger',ownProfileId,'storage.key'),encoded,{flag:'wx',mode:0o600,flush:true});
    } finally { root.fill(0); device.fill(0); key.fill(0); scope.seed=null; }
  }
  const ready = new Promise(resolve => app.once('browser-window-created', (_event, window) =>
    window.webContents.once('did-finish-load', () => resolve(window))));
  const histories = require('../electron/friends-history-service.cjs');
  const createHistory = histories.createFriendsHistoryService;
  let history;
  histories.createFriendsHistoryService = options => (history = createHistory(options));
  const main = require('../electron/main.cjs');
  if (mode === 'presence') {
    const api = require(path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE));
    const openTLS = fixtureTLS({ origin: tls.dialOrigin, certPem: tls.certPem }, tls.origin, tls.pin, {pinOnly:true});
    const exactPeer = scope => scope.localProfileId === ownProfileId && scope.localDeviceId === ownDeviceId &&
      scope.peerProfileId === peerProfileId && scope.peerDeviceId === peerDeviceId;
    main.configureDevelopmentFriendsMessaging({ firstContactRequests: { nativeSignal: {
      api, policy: 'community-members', maximumRequests: 8, directTextTTL: 15_000,
      requireCompleteTextRoster: true, openTLS,
      ownDeviceSync: { packetTTL: 45_000, preKeyTTL: 50_000, presence: {
        requestTTL: 25_000, readPublisherProof: async () => null,
      } },
      profileExchange: { ttlMs: 15_000, pageLimit: 8, maxPendingEnvelopes: 16,
        maxPayloadBytes: 16_384, supportsPeer: exactPeer,
        contactPresence: { ttlMs: 40_000, pageLimit: 2, maxPendingEnvelopes: 4, supportsPeer: exactPeer },
      },
    } } });
  }
  if (mode === 'accept') {
    const credentials = new CredentialStore(path.join(partyProfileDirectory, 'credentials'), {
      isEncryptionAvailable: () => safeStorage.isAsyncEncryptionAvailable(),
      encryptString: value => safeStorage.encryptStringAsync(value),
      decryptString: async bytes => (await safeStorage.decryptStringAsync(bytes)).result,
    });
    const identity = new FriendsIdentity(credentials);
    const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
    const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
    const api = require(path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE));
    const openTLS = fixtureTLS({ origin: tls.dialOrigin, certPem: tls.certPem }, tls.origin, tls.pin, {pinOnly:true});
    const requestActions = createNativeFriendsRequestActions({identity, devices, rosters, api, openTLS,
      policy: 'community-members', maximumRequests: 8, clock: Date.now, requireSelectedConsentRoute:true });
    main.configureDevelopmentFriendsMessaging({ requestActions });
  }
  const window = await Promise.race([ready, delay(8_000).then(() => assert.fail('Recipient Paw Main did not load'))]);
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
    await run('localStorage.setItem("pawtalk.onboarding","complete"); localStorage.setItem("pawtalk.nickname","Recipient QA");');
    const loaded = new Promise(resolve => window.webContents.once('did-finish-load', resolve));
    window.reload();
    await loaded;
    assert.deepEqual(await run('Promise.all([document.hasFocus(), document.hidden, window.desktop.getFriendsSystemAccess()])'), [true, false, 'available']);
    assert.equal((await run('window.desktop.getFriendsIdentity()')).profileId, ownProfileId);
    async function until(expression, label, timeout = 8_000) {
      const deadline = Date.now() + timeout;
      while (Date.now() < deadline) {
        if (await run('Boolean(' + expression + ')')) return;
        await delay(50);
      }
      const buttons = await run('[...document.querySelectorAll("button")].filter(e=>e.getClientRects().length)' +
        '.map(e=>e.getAttribute("aria-label")||e.textContent.trim()).slice(0,30)');
      const diagnostic = await run('window.desktop.listFriendsRequests().then(x=>({status:x.status, count:x.rows?.length})).catch(e=>({code:e.message}))');
      const view = await run('document.querySelector(".friends-workspace")?.innerText.slice(0,350)');
      const peerProfile = mode === 'presence' ? await run('window.desktop.getFriendsPeerProfile(' + JSON.stringify(peerProfileId) +
        ').then(x=>({status:x.status,presence:x.presence})).catch(e=>({code:e.message}))') : undefined;
      const dialog = mode === 'presence' ? await run('document.querySelector(".friends-peer-profile")?.innerText.slice(0,350)') : undefined;
      throw new Error(label + ' ' + JSON.stringify({buttons, diagnostic, view, peerProfile, dialog,
        ...(mode === 'presence' && { activityAgeMs: Date.now() - expectedPresenceAtMs,
          focused: await run('document.hasFocus()'), hidden: await run('document.hidden'),
          actionDisabled: await run('document.querySelector(".friends-peer-profile-open")?.getAttribute("aria-disabled")'),
          online: await run('(()=>{const b=[...document.querySelectorAll(".friends-directory-filter button")].find(x=>x.textContent.trim()==="В сети"); return b && {pressed:b.getAttribute("aria-pressed"),disabled:b.disabled}})()') })}));
    }
    const select = selector => 'document.querySelector(' + JSON.stringify(selector) + ')';
    async function click(expression, label) {
      await until(expression, label);
      await run('(' + expression + ').click(); true');
    }
    await click(select('.member-home'), 'Recipient Paw home unavailable');
    await delay(150);
    const retry = '[...document.querySelectorAll(".friends-workspace button")].find(el=>el.textContent.trim()==="Повторить" && !el.disabled)';
    if (await run('Boolean(' + retry + ')')) await click(retry, 'Recipient initial profile retry unavailable');
    function scopedRow(selector) {
      return '[...document.querySelectorAll(' + JSON.stringify(selector) + ')].find(el=>el.getAttribute("aria-label")===' +
        JSON.stringify(peerProfileId) + ' || el.textContent.includes(' + JSON.stringify(peerProfileId) + '))';
    }
    if (mode === 'accept') {
      await click(select('.friends-nav-requests'), 'Recipient Requests page unavailable');
      const row = scopedRow('.friends-directory-rows li');
      await until('(' + row + ')?.innerText.includes("Входящий запрос")', 'Expected exact sender incoming request was not visible');
      const accept = '[...(' + row + ' || document.body).querySelectorAll(".friends-request-actions button")]' +
        '.find(el=>el.textContent.trim()==="Принять запрос" && !el.disabled)';
      await click(accept, 'Expected visible recipient accept control missing');
      await until(select('.friends-conversations-peer') + '?.textContent === ' + JSON.stringify(peerProfileId),
        'Accept did not open conversation with the exact sender');
      process.stdout.write('PAW_RECIPIENT_ACCEPTED_UI\n');
      while (!existsSync(control + '.close')) await delay(50);
    } else {
      if (mode === 'read') assert.match(historyMessageId, /^[0-9a-f]{64}$/);
      else assert.ok(Number.isSafeInteger(expectedPresenceAtMs) && expectedPresenceAtMs > 0);
      await click(select('.friends-nav-friends'), 'Recipient Friends page unavailable after reopen');
      const currentPeer = select('.friends-conversations-peer') + '?.textContent === ' + JSON.stringify(peerProfileId);
      const exactFriend = scopedRow('.friends-directory-conversation');
      await until('(' + currentPeer + ') || (' + exactFriend + ')', 'Accepted peer missing on recipient relaunch');
      if (!await run(currentPeer)) await click(exactFriend, 'Recipient could not reopen exact friend');
      await until(currentPeer, 'Recipient reopened the wrong conversation');
      if (mode === 'presence') {
        const peerRead = 'window.desktop.getFriendsPeerProfile(' + JSON.stringify(peerProfileId) + ')';
        let current;
        const routeDeadline = Date.now() + 6_000;
        do {
          current = await run(peerRead);
          if (current.status === 'ready' && current.presence?.lastActivityAtMs === expectedPresenceAtMs) break;
          await delay(50);
        } while (Date.now() < routeDeadline);
        assert.equal(current?.presence?.lastActivityAtMs, expectedPresenceAtMs,
          'Stock Main did not expose the exact authenticated contact pulse after route restoration');
        await until(select('.friends-peer-profile-open') + ' && ' + select('.friends-peer-profile-open') +
          '.getAttribute("aria-disabled")!=="true" && document.hasFocus()',
          'Recipient peer profile action unavailable');
        await run(select('.friends-peer-profile-open') + '.click(); true');
        const pulse = select('.friends-peer-profile');
        await until(pulse + '?.innerText.includes("Готов общаться") && ' + pulse + '?.querySelector("time")',
          'Stock Paw did not show the current authenticated contact presence');
        const observed = await run(pulse + '.querySelector("time").dateTime');
        assert.equal(observed, new Date(expectedPresenceAtMs).toISOString(),
          'Stock Paw displayed a different last-activity observation');
        await click(select('.friends-peer-profile .modal-heading button'), 'Recipient peer profile close action unavailable');
        await until('!document.querySelector(".friends-peer-profile")', 'Recipient peer profile did not close');
        const backToFriends = '[...document.querySelectorAll(".friends-conversations-actions button")].find(el=>el.textContent.trim()==="Друзья")';
        await click(backToFriends, 'Recipient did not return to Friends directory');
        const online = '[...document.querySelectorAll(".friends-directory-filter button")].find(el=>el.textContent.trim()==="В сети")';
        await until('(' + online + ') && !(' + online + ').disabled', 'Recipient Online filter unavailable');
        await run('(' + online + ').click(); true');
        await until('(' + exactFriend + ') && (' + online + ').getAttribute("aria-pressed")==="true"',
          'Exact online friend disappeared from the stock Online filter');
        process.stdout.write('PAW_RECIPIENT_PRESENCE_UI\n');
      } else {
        const textMatch = '[...document.querySelectorAll(".friends-conversations-messages li")]' +
          '.filter(el=>el.id.endsWith(' + JSON.stringify('-incoming:' + historyMessageId) + ') && el.innerText.includes(' + JSON.stringify(text) + '))';
        await until(textMatch + '.length === 1', 'Recipient Paw timeline did not show the exact first message ID and text once');
        process.stdout.write('PAW_RECIPIENT_HISTORY_UI\n');
      }
    }
  } finally {
    focused = false;
    window.emit('blur');
    await history.close();
    powerMonitor.getSystemIdleState = osIdle;
  }
}
execute().then(() => app.quit()).catch(error => {
  process.stderr.write(error.stack + '\n', () => app.exit(1));
});
