'use strict';

// Test-only seed of two confirmed contacts in a disposable, encrypted Paw profile.
// Peer public roots are generated here; their private keys are never stored or used.
const assert = require('node:assert/strict');
const { createHash, generateKeyPairSync, randomBytes } = require('node:crypto');
const { mkdirSync, writeFileSync } = require('node:fs');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { app, powerMonitor, safeStorage } = require('electron');
const { CredentialStore } = require('../electron/credentials.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { createFriendsFirstDeviceSetup } = require('../electron/friends-first-device-setup.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { friendsProfileIdForRoot } = require('../electron/friends-root-public.cjs');
const { DMStorageKeyProvider } = require('../electron/dm-storage-keys.cjs');
const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');

const qaRoot = path.resolve(process.env.PAWTALK_TEST_FRIENDS_NATIVE_UI_DIR ?? '');
assert.match(path.basename(qaRoot), /^friends-native-ui-[a-f0-9]{32}$/);
assert.equal(process.platform, 'win32');
app.setPath('userData', qaRoot);
app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('disable-gpu-shader-disk-cache');
delete process.env.PAWTALK_DEV_URL;
process.argv.push('--smoke', '--offscreen-smoke');

const rosterPolicy = { rosterLifetimeMs: 180_000, writerLifetimeMs: 240_000 };
const peerAlias = ['Mira', [...'صديق من جهة أخرى '.repeat(5)].slice(0, 64).join('').trim()];
const draftText = ['First native draft', 'Second native draft'];
const requireCurrent = () => true;

async function seedProfile(native) {
  const credentials = new CredentialStore(path.join(qaRoot, 'credentials'), safeStorage);
  const identity = new FriendsIdentity(credentials);
  const own = await identity.create();
  const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  const firstDevice = createFriendsFirstDeviceSetup({ identity, devices, rosters,
    readPolicy: () => rosterPolicy, clock: Date.now });
  const scope = { profileId: own.profileId, requireCurrent, documentCurrent: requireCurrent };
  const preview = await firstDevice.preview(scope);
  assert.equal(preview.status, 'setup-required');
  assert.deepEqual(await firstDevice.apply({ ...scope, token: preview.token }), { status: 'ready' });
  const ownDevice = await devices.get(own.profileId);
  assert.match(ownDevice.deviceId, /^[a-f0-9]{64}$/);

  const keys = new DMStorageKeyProvider({ root: path.join(qaRoot, 'messenger'), safeStorage });
  let copiedKey;
  const storage = await keys.initialize(own.profileId, ({ databasePath, key }) => {
    copiedKey = Buffer.from(key);
    return new DMTransactionalState(native.open(databasePath, copiedKey, 'initialize'), own.profileId);
  });
  const peers = [];
  try {
    const pairs = new FriendsPairStore({ storage, localProfileId: own.profileId });
    for (let index = 0; index < 2; index++) {
      const { publicKey } = generateKeyPairSync('ed25519');
      const peerRoot = publicKey.export({ format: 'jwk' }).x;
      const peerId = friendsProfileIdForRoot(peerRoot);
      assert.match(peerId, /^[a-f0-9]{64}$/);
      const friendSinceMs = Date.now() - 3_000 + index;
      const requestId = randomBytes(32).toString('hex');
      const requestDigest = randomBytes(32).toString('hex');
      assert.equal(await pairs.compareAndSetPair(own.profileId, peerId, null, {
        peerRoot, peerTrust: 'tofu', pair: { localProfileId: own.profileId, peerProfileId: peerId,
          blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: friendSinceMs, friendSinceMs,
          requests: [{ requestId, requestDigest, senderProfileId: own.profileId, recipientProfileId: peerId,
            issuedAtMs: friendSinceMs - 1, expiresAtMs: Date.now() + 120_000, status: 'accepted' }],
        },
      }), true);
      await storage.transaction(tx => pairs.writeAliasFromTransaction(tx, own.profileId, peerId, peerAlias[index]));
      peers.push({ peerId, alias: peerAlias[index] });
    }
    assert.deepEqual((await pairs.listDirectory({ kind: 'friends', limit: 10, nowMs: Date.now() })).rows.map(row => row.peerId).sort(),
      peers.map(peer => peer.peerId).sort());
  } finally {
    await storage.close();
    copiedKey?.fill(0);
  }
  return { profileId: own.profileId, peers };
}

async function inspectWindow(seed) {
  const created = new Promise(resolve => app.once('browser-window-created', (_event, window) =>
    window.webContents.once('did-finish-load', () => resolve(window))));
  const main = require('../electron/main.cjs');
  main.configureDevelopmentFriendsMessaging({ readFirstDeviceRosterPolicy: () => rosterPolicy });
  const window = await Promise.race([created, delay(10_000).then(() => { throw new Error('Paw Main did not load'); })]);
  assert.deepEqual([app.isPackaged, window.webContents.getLastWebPreferences().sandbox,
    window.webContents.getLastWebPreferences().contextIsolation, window.webContents.getLastWebPreferences().nodeIntegration],
    [false, true, true, false]);
  window.isVisible = () => true;
  window.isFocused = () => true;
  window.webContents.debugger.attach('1.3');
  await window.webContents.debugger.sendCommand('Emulation.setFocusEmulationEnabled', { enabled: true });
  window.emit('focus');
  const run = script => window.webContents.executeJavaScript(script);
  async function until(script, label) {
    for (const end = Date.now() + 8_000; Date.now() < end;) {
      if (await run(`Boolean(${script})`)) return;
      await delay(50);
    }
    throw new Error(label);
  }
  const rows = `document.querySelectorAll('.friends-rail-dialogs .friends-directory-conversation')`;
  const profile = `document.querySelector('.home-friends-profile')`;
  const composer = `${profile}?.querySelector('.friends-draft-editor textarea')`;
  await run(`localStorage.setItem('pawtalk.onboarding','complete'); localStorage.setItem('pawtalk.nickname','Native UI QA');`);
  const reloaded = new Promise(resolve => window.webContents.once('did-finish-load', resolve));
  window.reload();
  await reloaded;
  await until(`document.querySelector('.member-home') && typeof window.desktop?.getFriendsIdentity === 'function'`,
    'Stock renderer/preload did not load');
  assert.equal((await run('window.desktop.getFriendsIdentity()')).profileId, seed.profileId);
  await run(`document.querySelector('.member-home').click()`);
  await until(`${rows}.length === 2`, 'Two protected contacts did not appear in the stock Paw sidebar');
  const labels = await run(`[...${rows}].map(row => row.textContent)`);
  assert(labels.some(label => label.includes(peerAlias[0])) && labels.some(label => label.includes(peerAlias[1])));
  assert.equal(await run(`(() => { const items=[...${rows}]; items[0].focus();
    items[0].dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowDown',bubbles:true}));
    const down=document.activeElement===items[1];
    items[1].dispatchEvent(new KeyboardEvent('keydown',{key:'Home',bubbles:true}));
    return down && document.activeElement===items[0]; })()`), true,
  'Native sidebar lost keyboard navigation');
  for (let index = 0; index < 2; index++) {
    await run(`[...${rows}].find(row => row.textContent.includes(${JSON.stringify(peerAlias[index])})).click()`);
    await until(`${profile}?.querySelector('.friends-conversation-heading bdi')?.textContent === ${JSON.stringify(peerAlias[index])}`,
      'Conversation header did not identify exact peer');
    const heading = await run(`(() => { const h=${profile}.querySelector('.friends-conversation-heading');
      return { name:h.querySelector('bdi').textContent, full:document.getElementById(h.getAttribute('aria-describedby'))?.textContent,
        avatar:!!h.querySelector('.avatar'), focused:document.activeElement===h }; })()`);
    assert.deepEqual(heading, { name:peerAlias[index], full:seed.peers[index].peerId, avatar:true, focused:true });
    await until(composer, 'Protected draft editor did not appear');
    await run(`(() => { const field=${composer}; Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value')
      .set.call(field,${JSON.stringify(draftText[index])}); field.dispatchEvent(new Event('input',{bubbles:true})); })()`);
    await until(`${composer}?.value === ${JSON.stringify(draftText[index])}`, 'Draft edit not reflected');
  }
  await run(`[...${rows}].find(row => row.textContent.includes(${JSON.stringify(peerAlias[0])})).click()`);
  await until(`${composer}?.value === ${JSON.stringify(draftText[0])}`, 'First protected draft not restored');
  const geometry = [];
  window.setSize(940, 680);
  for (const [label, savedTheme] of [['dark',{ fontSize:18 }], ['light',{ background:'#f4f5fa', fontSize:18 }]]) {
    await run(`localStorage.setItem('pawtalk.theme',${JSON.stringify(JSON.stringify(savedTheme))})`);
    const themeLoaded = new Promise(resolve => window.webContents.once('did-finish-load', resolve));
    window.reload();
    await themeLoaded;
    await until(`document.querySelector('.member-home')`, 'The themed Paw window did not reload');
    await run(`document.querySelector('.member-home').click()`);
    await until(`${rows}.length === 2`, 'Themed Paw sidebar lost protected contacts');
    await run(`[...${rows}].find(row => row.textContent.includes(${JSON.stringify(peerAlias[1])})).click()`);
    await until(`${profile}?.querySelector('.friends-conversation-heading bdi')?.textContent === ${JSON.stringify(peerAlias[1])}`,
      'Themed conversation did not restore its peer heading');
    await until(`${composer}?.value === ${JSON.stringify(draftText[1])}`,
      'Protected second draft did not survive themed window reload');
    await run(`(() => { const divider=document.querySelector('.member-sidebar-divider'); divider.focus();
      divider.dispatchEvent(new KeyboardEvent('keydown',{key:'Home',bubbles:true})); ${profile}.style.width='320px'; })()`);
    await until(`Math.round(document.querySelector('.member-channels').getBoundingClientRect().width) === 220`,
      'Keyboard Home did not set the narrow sidebar width');
    const measured = await run(`(() => { const h=${profile}.querySelector('.friends-conversation-heading');
      const p=${profile}; const n=h.querySelector('bdi'); const r=h.getBoundingClientRect();
      const list=document.querySelector('#server-channels .member-channel-scroll');
      return { viewport:[innerWidth,innerHeight], profile:Math.round(p.getBoundingClientRect().width), heading:Math.round(r.width),
        name:Math.round(n.getBoundingClientRect().width), overflow:n.scrollWidth>n.clientWidth,
        inside:r.right<=p.getBoundingClientRect().right-20,
        sidebarWidth:Math.round(document.querySelector('.member-channels').getBoundingClientRect().width),
        sidebarOverflow:list.scrollWidth>list.clientWidth,
        background:getComputedStyle(p).backgroundColor, scheme:document.documentElement.style.colorScheme }; })()`);
    assert.equal(measured.inside, true);
    assert.equal(measured.overflow, true);
    assert.equal(measured.sidebarOverflow, false);
    assert.equal(measured.sidebarWidth, 220);
    assert(measured.viewport[0] <= 940 && measured.viewport[0] >= 900);
    assert.equal(measured.scheme, label);
    await run(`new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))`);
    await delay(80);
    const snapshot = (await window.webContents.capturePage()).toPNG();
    assert(snapshot.length > 10_000, 'Native theme snapshot was empty');
    writeFileSync(path.join(path.dirname(qaRoot), label + '.png'), snapshot, { flag:'wx' });
    measured.snapshotSha256 = createHash('sha256').update(snapshot).digest('hex');
    await run(`(() => { const list=document.querySelector('#server-channels .member-channel-scroll');
      list.scrollTop=list.scrollHeight; })()`);
    await run(`new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))`);
    const contactRowsVisible = await run(`(() => { const list=document.querySelector('#server-channels .member-channel-scroll');
      const box=list.getBoundingClientRect(); return [...${rows}].every(row => {
        const r=row.getBoundingClientRect(); return r.width>0 && r.left>=box.left-1 && r.right<=box.right+1 &&
          r.top>=box.top-1 && r.bottom<=box.bottom+1;
      }); })()`);
    assert.equal(contactRowsVisible, true, 'Both protected contacts did not fit in the narrow sidebar viewport');
    await delay(80);
    const contactsSnapshot = (await window.webContents.capturePage()).toPNG();
    assert(contactsSnapshot.length > 10_000);
    writeFileSync(path.join(path.dirname(qaRoot), label + '-contacts.png'), contactsSnapshot, { flag:'wx' });
    measured.contactsSnapshotSha256 = createHash('sha256').update(contactsSnapshot).digest('hex');
    geometry.push({ theme:label, ...measured });
  }
  assert.notEqual(geometry[0].background, geometry[1].background);
  await run(`${profile}.style.width=''`);
  const communityServerCount = await run(`document.querySelectorAll('.member-server-list .member-orb').length`);
  powerMonitor.emit('lock-screen');
  assert.equal(await run('window.desktop.getFriendsSystemAccess()'), 'locked');
  await until(`!document.body.textContent.includes(${JSON.stringify(peerAlias[0])}) &&
    !document.body.textContent.includes(${JSON.stringify(peerAlias[1])}) &&
    !document.body.textContent.includes(${JSON.stringify(draftText[0])}) &&
    !document.body.textContent.includes(${JSON.stringify(draftText[1])}) &&
    !document.querySelector('.friends-rail-dialogs') &&
    document.body.textContent.includes('Хранилище заблокировано')`,
    'Windows lock left private contacts visible');
  return { result:'PASS', profileId:seed.profileId, protectedPeers:2, drafts:2, geometry,
    communityServerCount, runtime:process.versions.electron, packaged:false, seededPairs:'test-only' };
}

app.whenReady().then(async () => {
  assert.equal(safeStorage.isEncryptionAvailable(), true);
  mkdirSync(qaRoot, { recursive:true });
  writeFileSync(path.join(qaRoot,'language.json'),'{' + '"language":"ru"}');
  writeFileSync(path.join(qaRoot,'update-settings.json'),'{' + '"enabled":false}');
  const native = require(path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE));
  const seed = await seedProfile(native);
  const result = await inspectWindow(seed);
  process.stdout.write('PAW_NATIVE_UI_RESULT ' + JSON.stringify(result) + '\n', () => app.exit(0));
}).catch(error => { process.stderr.write(error.stack + '\n', () => app.exit(1)); });
