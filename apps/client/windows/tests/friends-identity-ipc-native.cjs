const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const { mkdirSync, mkdtempSync } = require('node:fs');
const path = require('node:path');
const { app, BrowserWindow, clipboard, dialog, powerMonitor } = require('electron');

if (process.platform !== 'win32' || app.isPackaged) {
  throw new Error('Friends identity IPC smoke requires development Electron on Windows');
}

const qaDirectory = process.env.PAWTALK_TEST_FRIENDS_PROFILE_PARENT ? path.resolve(process.env.PAWTALK_TEST_FRIENDS_PROFILE_PARENT) : path.resolve(__dirname, '../../../../release/qa');
mkdirSync(qaDirectory, { recursive: true });
const profile = mkdtempSync(path.join(qaDirectory, 'friends-identity-ipc-'));
const credentials = path.join(profile, 'credentials');
const preload = path.resolve(__dirname, '../electron/preload.cjs');
const renderer = 'data:text/html;charset=utf-8,' + encodeURIComponent('<!doctype html><title>Friends identity IPC fixture</title>');

app.setName('PawTalk Friends Identity IPC smoke');
app.setPath('userData', profile);
app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');
// Exercise the real handler without replacing the desktop's clipboard.
let copiedCard;
clipboard.writeText = value => { copiedCard = value; };
let attachmentDialogOpened = false;
dialog.showSaveDialog = async () => {
  attachmentDialogOpened = true;
  return { canceled: true };
};
let attachmentChooserOpened = false;
dialog.showOpenDialog = async () => {
  attachmentChooserOpened = true;
  return { canceled: true };
};
let approveSetup = false;
const setupPrompts = [];
dialog.showMessageBox = async (_parent, options) => {
  setupPrompts.push(options);
  if (process.argv.includes('--with-presence-assignment') && approveSetup &&
      options.title === 'Назначить устройство для статуса') {
    _parent.emit('blur');
    _parent.emit('focus');
  }
  return { response: approveSetup ? 1 : 0 };
};
delete process.env.PAWTALK_DEV_URL;
process.argv.push('--smoke', '--offscreen-smoke');

const watchdog = setTimeout(() => {
  console.error('Friends identity IPC smoke timed out');
  app.exit(1);
}, 20000);

const client = new Promise(resolve => {
  app.once('browser-window-created', (_event, window) => {
    // Exercise the production primary document binding. The unrelated window below uses the data fixture.
    window.webContents.once('did-finish-load', () => resolve(window));
  });
});
const withQualifiedPreview = process.argv.includes('--with-qualified-preview');
const withNativeAttachments = process.argv.includes('--with-native-attachments') || withQualifiedPreview;
let qualifiedPreviewScope;
const trustedOpenTLS = () => assert.fail('No Relay dial in the identity smoke');
let consentOpenTLS;
if (withQualifiedPreview) {
  const consent = require('../electron/friends-native-consent-provider.cjs');
  const original = consent.createFriendsNativeConsentProvider;
  consent.createFriendsNativeConsentProvider = options => {
    consentOpenTLS = options.openTLS;
    return original(options);
  };
}
if (withNativeAttachments) {
  const direct = require('../electron/friends-native-direct-messaging.cjs');
  const original = direct.createNativeFriendsDirectMessaging;
  direct.createNativeFriendsDirectMessaging = options => {
    qualifiedPreviewScope = options.attachments?.previewQualification;
    return original(options);
  };
}
const main = require('../electron/main.cjs');
const withStandbyScope = process.argv.includes('--with-standby-scope');
const withPresenceAssignment = process.argv.includes('--with-presence-assignment');
const withSetupPolicy = withStandbyScope || withPresenceAssignment || process.argv.includes('--with-first-device-policy');
const withOwnInvites = process.argv.includes('--with-own-invites');
const withNativeInteractive = process.argv.includes('--with-native-interactive');
const withNativeWorker = withStandbyScope || withPresenceAssignment || withNativeAttachments || withNativeInteractive ||
  process.argv.includes('--with-native-first-contact');
const withNativeTarget = withNativeWorker || process.argv.includes('--with-native-target');
if (withSetupPolicy || withOwnInvites || withNativeTarget) {
  const developmentMessaging = {
    ...(withSetupPolicy && { readFirstDeviceRosterPolicy: () => ({ rosterLifetimeMs: 60_000, writerLifetimeMs: 120_000 }) }),
    ...(withOwnInvites && { enableOwnInvites: true }),
    ...(withNativeTarget && { firstContactRequests: withNativeWorker ? { nativeSignal: {
      api: require(path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE)), policy: 'community-members', maximumRequests: 8,
      directTextTTL: 15_000,
      ...(withQualifiedPreview && { openTLS: trustedOpenTLS }),
      ...(withStandbyScope && {
        standbyText: { supportsPeer: () => false },
        routeDisclosure: { ttlMs: 15_000, supportsPeer: () => false, mayDisclose: () => false,
          candidateConsent: { ttlMs: 10_000, supportsPeer: () => false } },
      }),
      ...(withPresenceAssignment && { ownDeviceSync: { packetTTL: 15_000, preKeyTTL: 30_000,
        presence: { requestTTL: 7500, assignmentTTL: 30_000 } } }),
      ...(withNativeAttachments && { attachments: { fileTTL: 60_000, supportsPeer: () => false,
        ...(withQualifiedPreview && { previewQualification: true }) } }),
      ...(withNativeInteractive && { interactive: { ttl: 30_000, pageLimit: 8, supportsPeer: () => false,
        limits: { maxPayloadBytes: 8192, maxPendingEnvelopes: 16, maxEnvelopeRecords: 32, maxAdmissionBytes: 64 * 1024,
          journal: { maxEventBytes: 4096, maxEvents: 32, maxJournalBytes: 64 * 1024 } } } }),
    } } : { openWorker: () => assert.fail('fresh profile has no request to resume') } }),
  };
  if (withQualifiedPreview) {
    const native = developmentMessaging.firstContactRequests.nativeSignal;
    assert.throws(() => main.configureDevelopmentFriendsMessaging({ ...developmentMessaging,
      firstContactRequests: { nativeSignal: { ...native, openTLS: true } } }),
    /Development Friends first-contact requests cannot be configured/);
    assert.throws(() => main.configureDevelopmentFriendsMessaging({ ...developmentMessaging,
      firstContactRequests: { nativeSignal: { ...native,
        attachments: { ...native.attachments, previewQualification: {} } } } }),
    /Development Friends first-contact requests cannot be configured/);
  }
  main.configureDevelopmentFriendsMessaging(developmentMessaging);
}
const verifiedCard = profileId => ({ status: 'verified-card', profileId,
  ...(withNativeTarget && { canQueueFirstContact: true }) });

async function credentialNames() {
  try {
    return (await fs.readdir(credentials)).sort();
  } catch (error) {
    if (error.code === 'ENOENT') return [];
    throw error;
  }
}

client.then(async window => {
  const run = code => window.webContents.executeJavaScript(code);
  const before = await credentialNames();
  assert.deepEqual(before, [], 'the fresh profile has no saved credentials');
  assert.equal(await run('window.desktop.getFriendsSystemAccess()'), 'available');
  assert.equal(await run('window.desktop.repairPawLock()'), 'unavailable',
    'a missing profile cannot enter the Paw Lock repair path');
  if (withQualifiedPreview) {
    assert.equal(consentOpenTLS, trustedOpenTLS, 'Main must pass only the trusted development TLS dialer to consent');
    assert.equal(qualifiedPreviewScope?.BrowserWindow, BrowserWindow);
    assert.equal(qualifiedPreviewScope?.nativeImage, require('electron').nativeImage);
    assert.equal(typeof qualifiedPreviewScope?.allowsIncoming, 'function');
  } else if (withNativeAttachments) assert.equal(qualifiedPreviewScope, undefined,
    'ordinary development files do not activate v5 previews');
  assert.equal(await run('window.desktop.getFriendsIdentity()'), null);
  assert.deepEqual(await credentialNames(), before, 'reading the missing root must not write');

  const other = new BrowserWindow({
    show: false,
    webPreferences: { preload, contextIsolation: true, sandbox: true, nodeIntegration: false },
  });
  try {
    await other.loadURL(renderer);
    for (const method of ['getFriendsSystemAccess', 'unlockPaw', 'repairPawLock', 'getPawLockSettings',
      'changePawLockSettings', 'lockPaw', 'getFriendsIdentity', 'createFriendsIdentity', 'copyFriendsProfileId', 'copyFriendsMessageText',
      'copyFriendsContactCard', 'showFriendsContactCard', 'copyShownFriendsContactCard', 'inspectFriendsContactCard',
      'previewFriendsRelayChoices', 'previewFriendsRelayRevocation', 'applyFriendsRelayChoice',
      'listFriendsOwnDeviceRelays', 'applyFriendsOwnDeviceRelay', 'friendsPresenceAssignmentAvailable', 'assignFriendsPresencePublisher',
      'friendsRelayEnrollmentPreview', 'friendsRelayEnrollmentApply',
      'friendsFirstDeviceSetupPreview', 'friendsFirstDeviceSetupApply',
      'previewFriendsFirstContact', 'queueFriendsFirstContact', 'listFriendsRelayCandidates', 'offerFriendsRelayCandidate',
      'listFriendsStandbySendTarget', 'sendFriendsStandbyText',
      'listFriendsOwnInviteRoutes', 'listFriendsOwnInvites', 'issueFriendsOwnInvite', 'revokeFriendsOwnInvite',
      'actOnFriendsInteractiveMessage', 'createFriendsInteractiveMessage',
      'saveFriendsAttachment', 'queueFriendsAttachment', 'previewFriendsAttachment']) {
      const rejected = await other.webContents.executeJavaScript(`window.desktop.${method}().then(
        () => false, error => error.message.includes('Unauthorized IPC'))`);
      assert.equal(rejected, true, `an unrelated webContents cannot call ${method}`);
    }
  } finally {
    other.destroy();
  }
  assert.deepEqual(await credentialNames(), before, 'unauthorized creation must not write');

  if (process.argv.includes('--paw-repair-only')) {
    console.log('PASS Paw Lock repair IPC rejects a missing profile and unrelated renderer');
    clearTimeout(watchdog);
    app.exit(0);
    return;
  }

  const [created, concurrentlyCreated] = await run(
    'Promise.all([window.desktop.createFriendsIdentity(), window.desktop.createFriendsIdentity()])',
  );
  assert.deepEqual(Object.keys(created), ['profileId']);
  assert.match(created.profileId, /^[a-f0-9]{64}$/);
  assert.deepEqual(concurrentlyCreated, created);
  assert.deepEqual(await run('window.desktop.getFriendsIdentity()'), created);
  const noDeviceRelays = await run(`window.desktop.listFriendsOwnDeviceRelays('${created.profileId}', '${'a'.repeat(64)}', '${'b'.repeat(64)}', null)`);
  assert.deepEqual(Object.keys(noDeviceRelays), ['status']);
  assert.ok(['locked', 'unavailable'].includes(noDeviceRelays.status), 'a profile without a valid local roster must not expose Relay choices');
  const afterCreate = await credentialNames();
  assert.equal(afterCreate.length, 1, 'explicit creation adds one protected credential');
  assert.match(afterCreate[0], /^[a-f0-9]{64}\.secret$/);
  assert.deepEqual(await run('window.desktop.createFriendsIdentity()'), created, 'explicit retry returns the same root ID');
  assert.deepEqual(await credentialNames(), afterCreate);

  const credentialFile = path.join(credentials, afterCreate[0]);
  const beforeCopy = await fs.readFile(credentialFile);
  const beforeCopyStat = await fs.stat(credentialFile);
  const otherId = created.profileId === 'a'.repeat(64) ? 'b'.repeat(64) : 'a'.repeat(64);
  assert.equal(await run(`window.desktop.copyFriendsProfileId('${otherId}').then(
    () => false, error => error.message.includes('FRIENDS_PROFILE_ID_UNAVAILABLE'))`), true);
  assert.equal(copiedCard, undefined);
  assert.equal(await run(`window.desktop.copyFriendsProfileId('${created.profileId}')`), undefined);
  assert.equal(copiedCard, created.profileId);
  copiedCard = undefined;
  assert.equal(await run(`window.desktop.copyFriendsContactCard('${otherId}').then(
    () => false, error => error.message.includes('FRIENDS_CONTACT_CARD_UNAVAILABLE'))`), true);
  assert.equal(copiedCard, undefined);
  assert.equal(await run(`window.desktop.copyFriendsContactCard('${created.profileId}')`), undefined);
  assert.match(copiedCard, /^pawtalk-friends:v1:/);
  const payload = JSON.parse(Buffer.from(copiedCard.split(':')[2], 'base64url').toString('utf8'));
  assert.equal(payload.purpose, 'identity-only');
  assert.deepEqual(payload.routes, []);
  const preview = await run(`window.desktop.inspectFriendsContactCard(${JSON.stringify(copiedCard)})`);
  assert.deepEqual(preview, verifiedCard(created.profileId));
  assert.deepEqual(await run("window.desktop.inspectFriendsContactCard('not a card')"), { status: 'invalid-card' });
  assert.deepEqual(await credentialNames(), afterCreate);
  assert.deepEqual(await fs.readFile(credentialFile), beforeCopy);
  assert.equal((await fs.stat(credentialFile)).mtimeMs, beforeCopyStat.mtimeMs,
    'copy and preview must not rewrite the stored profile');

  // The offscreen smoke supplies deterministic foreground signals and intercepts clipboard writes.
  let focused = true;
  window.isVisible = () => true;
  window.isFocused = () => focused;
  if (withQualifiedPreview) assert.equal(qualifiedPreviewScope.allowsIncoming(), true);
  const message = '🐾'.repeat(16384);
  const attachment = { peerId: '7'.repeat(64), messageId: '8'.repeat(64) };
  const saveAttachment = input => 'window.desktop.saveFriendsAttachment(' + JSON.stringify(input) + ')';
  const queueAttachment = input => 'window.desktop.queueFriendsAttachment(' + JSON.stringify(input) + ')';
  const previewAttachment = input => 'window.desktop.previewFriendsAttachment(' + JSON.stringify(input) + ')';
  const queueTarget = { peerId: attachment.peerId, token: 'a'.repeat(32) };
  const copy = value => `window.desktop.copyFriendsMessageText(${JSON.stringify(value)})`;
  const rejected = (expression, code) => expression + `.then(() => false, error => error.message.includes('${code}'))`;
  const showOwn = `window.desktop.showFriendsContactCard('${created.profileId}')`;
  copiedCard = undefined;
  const shown = await run(showOwn);
  assert.deepEqual(Object.keys(shown), withOwnInvites ? ['text', 'expiresAtMs', 'inviteCodesAvailable'] : ['text', 'expiresAtMs']);
  if (withOwnInvites) assert.equal(shown.inviteCodesAvailable, true);
  assert.deepEqual(await run(`window.desktop.listFriendsOwnInviteRoutes('${created.profileId}', null)`),
    { status: 'unavailable' });
  for (const method of ['listFriendsOwnInvites', 'issueFriendsOwnInvite', 'revokeFriendsOwnInvite']) {
    assert.deepEqual(await run(`window.desktop.${method}('${'a'.repeat(32)}', null)`), { status: 'unavailable' });
  }
  assert.ok(shown.expiresAtMs > Date.now());
  assert.equal(copiedCard, undefined, 'previewing does not modify the clipboard');
  assert.deepEqual(await run(`window.desktop.inspectFriendsContactCard(${JSON.stringify(shown.text)})`),
    verifiedCard(created.profileId));
  assert.deepEqual(await run(`window.desktop.previewFriendsRelayChoices(${JSON.stringify(shown.text)})`), { status: 'none' });
  assert.deepEqual(await run("window.desktop.previewFriendsRelayChoices('https://relay.pawtalk.net')"), { status: 'invalid-card' });
  assert.deepEqual(await run(`window.desktop.applyFriendsRelayChoice('${'f'.repeat(32)}')`), { status: 'unavailable' });
  assert.deepEqual(await run(`window.desktop.friendsRelayEnrollmentPreview('${'a'.repeat(64)}')`), { status: 'unavailable' });
  assert.deepEqual(await run(`window.desktop.friendsRelayEnrollmentApply('${'b'.repeat(32)}')`), { status: 'unavailable' });
  assert.deepEqual(await run(`window.desktop.previewFriendsFirstContact(${JSON.stringify(shown.text)}, '${'A'.repeat(43)}')`),
    { status: withNativeTarget ? 'unavailable' : 'none' });
  assert.deepEqual(await run(`window.desktop.queueFriendsFirstContact('${'e'.repeat(32)}')`), { status: 'unavailable' });
  assert.deepEqual(await run(`window.desktop.actOnFriendsInteractiveMessage(${JSON.stringify({ peerId: attachment.peerId,
    token: queueTarget.token, messageId: attachment.messageId, direction: 'incoming', action: { kind: 'vote', choiceId: null },
  })})`), { status: withNativeInteractive ? 'invalid-request' : 'unavailable' });
  const copyShown = `window.desktop.copyShownFriendsContactCard('${created.profileId}',${JSON.stringify(shown.text)})`;
  assert.equal(await run(copyShown), undefined);
  assert.equal(copiedCard, shown.text, 'the clipboard receives the exact shown identity-only card');
  assert.equal(await run(copy(message)), undefined);
  assert.deepEqual(await run(saveAttachment({ ...attachment, path: 'renderer-supplied path' })), { status: 'unavailable' });
  assert.deepEqual(await run(previewAttachment({ ...attachment, path: 'renderer-supplied path' })), { status: 'unavailable' });
  assert.deepEqual(await run(previewAttachment({ ...attachment, direction: 'incoming' })), { status: 'unavailable' });
  if (withQualifiedPreview) assert.deepEqual(await run(previewAttachment({ ...attachment, thumbnail: true })),
    { status: 'none' }, 'a renderer request cannot turn the development v5 gate into file access');
  assert.deepEqual(await run(queueAttachment({ ...queueTarget, sourcePath: 'renderer-supplied path' })), { status: 'unavailable' });
  assert.deepEqual(await run(queueAttachment(queueTarget)), { status: 'unavailable' });
  assert.equal(copiedCard, message, 'clipboard must receive the exact protected text beyond the Community byte limit');
  assert.equal(await run(rejected(copy(message + 'x'), 'FRIENDS_MESSAGE_COPY_INVALID_INPUT')), true);
  assert.equal(await run(rejected(`window.desktop.copyChatText(${JSON.stringify(message)})`, 'Invalid chat text')), true);
  const previewSetup = () => run(`window.desktop.friendsFirstDeviceSetupPreview('${created.profileId}')`);
  const applySetup = token => run(`window.desktop.friendsFirstDeviceSetupApply(${JSON.stringify(token)})`);
  const setup = await previewSetup();
  assert.deepEqual(await credentialNames(), afterCreate, 'preview must leave credentials untouched');
  if (withSetupPolicy) {
    assert.equal(setup.status, 'setup-required');
    assert.deepEqual(Object.keys(setup).sort(), ['status', 'token']);
    assert.deepEqual(await applySetup(setup.token), { status: 'cancelled' });
    assert.deepEqual(await credentialNames(), afterCreate, 'cancel must leave credentials untouched');
    assert.deepEqual(await applySetup(setup.token), { status: 'unavailable' });
    assert.equal(setupPrompts.length, 1);
    assert.ok(setupPrompts[0].detail.includes(created.profileId));
    assert.equal(setupPrompts[0].detail.split('\n').length, 3);
    approveSetup = true;
    const nextSetup = await previewSetup();
    assert.deepEqual(await applySetup(nextSetup.token), { status: 'ready' });
    assert.deepEqual(await previewSetup(), { status: 'ready' });
    assert.ok((await credentialNames()).length > afterCreate.length);
  } else {
    assert.deepEqual(setup, { status: 'policy-required' });
    assert.equal(setupPrompts.length, 0);
  }
  const standbyPeer = JSON.stringify(otherId);
  const arbitraryToken = JSON.stringify('a'.repeat(32));
  const lists = await run(`window.desktop.listFriendsRelayCandidates(${standbyPeer})`);
  assert.ok(lists.status === 'unavailable' || (lists.status === 'ready' && !lists.items?.length && !lists.offers?.length));
  assert.deepEqual(await run(`window.desktop.offerFriendsRelayCandidate(${standbyPeer}, ${arbitraryToken})`), { status: 'unavailable' });
  assert.deepEqual(await run(`window.desktop.listFriendsStandbySendTarget(${standbyPeer}, ${arbitraryToken})`), { status: 'unavailable' });
  const unexpectedSend = await run(`window.desktop.sendFriendsStandbyText(${standbyPeer}, 'Synthetic denied text', ${arbitraryToken})`);
  assert.ok(['invalid-request', 'storage-uninitialized', 'unavailable'].includes(unexpectedSend.status), JSON.stringify(unexpectedSend));
  const assignmentAvailable = () => run(`window.desktop.friendsPresenceAssignmentAvailable('${created.profileId}')`);
  if (withPresenceAssignment) {
    assert.equal(await assignmentAvailable(), true);
    const roster = await run(`window.desktop.listFriendsOwnDevices('${created.profileId}')`);
    assert.equal(roster.status, 'ready');
    const device = roster.devices.find(item => item.current).deviceId;
    const assign = (target = device, head = roster.rosterHead) =>
      run(`window.desktop.assignFriendsPresencePublisher('${created.profileId}', '${target}', '${head}')`);
    const oldPromptCount = setupPrompts.length;
    assert.deepEqual(await assign(otherId), { status: 'unavailable' });
    assert.equal(setupPrompts.length, oldPromptCount);
    approveSetup = false;
    assert.deepEqual(await assign(), { status: 'cancelled' });
    assert.equal(setupPrompts.length, oldPromptCount + 1);
    approveSetup = true;
    const assigned = await assign();
    assert.equal(assigned.status, 'assigned');
    assert.deepEqual(Object.keys(assigned).sort(), ['expiresAtMs', 'startsAtMs', 'status']);
    assert.ok(assigned.expiresAtMs > assigned.startsAtMs && setupPrompts.at(-1).detail.includes(device));
    const details = await run(`window.desktop.getFriendsProfileDetails('${created.profileId}')`);
    assert.equal(details.status, 'ready');
    const update = await run(`window.desktop.setFriendsProfileDetails('${created.profileId}', ${JSON.stringify({
      ...details.details, presence: 'invisible', shareLastActivity: false,
    })})`);
    assert.deepEqual(update.presencePolicy, { status: 'confirmed' });
    assert.equal(update.details.shareLastActivity, false);
    assert.deepEqual((await run(`window.desktop.getFriendsProfileDetails('${created.profileId}')`)).presencePolicy,
      { status: 'confirmed' });
    console.log('PASS production Main/preload protected presence designation and local publisher setting');
  } else assert.equal(await assignmentAvailable(), false);

  focused = false;
  window.emit('blur');
  if (withQualifiedPreview) assert.equal(qualifiedPreviewScope.allowsIncoming(), true,
    'background E2EE preview receipt remains eligible while presentation is locked');
  assert.equal(await run(rejected(copy('synthetic blurred clipboard text'), 'FRIENDS_MESSAGE_COPY_UNAVAILABLE')), true);
  assert.equal(await run(rejected(showOwn, 'FRIENDS_CONTACT_CARD_UNAVAILABLE')), true);
  assert.equal(await run(rejected(copyShown, 'FRIENDS_CONTACT_CARD_UNAVAILABLE')), true);
  assert.deepEqual(await run(saveAttachment(attachment)), { status: 'locked' });
  assert.deepEqual(await run(previewAttachment(attachment)), { status: 'locked' });
  assert.deepEqual(await run(previewAttachment({ ...attachment, direction: 'outgoing' })), { status: 'locked' });
  focused = true;
  powerMonitor.emit('lock-screen');
  if (withQualifiedPreview) assert.equal(qualifiedPreviewScope.allowsIncoming(), false);
  assert.equal(await run(rejected(copy('synthetic locked clipboard text'), 'FRIENDS_MESSAGE_COPY_UNAVAILABLE')), true);
  assert.deepEqual(await run(saveAttachment(attachment)), { status: 'locked' });
  assert.deepEqual(await run(previewAttachment(attachment)), { status: 'locked' });
  assert.equal(copiedCard, message, 'denied calls must leave the clipboard untouched');
  assert.deepEqual(await run(queueAttachment(queueTarget)), { status: 'locked' });
  assert.deepEqual(await previewSetup(), { status: 'locked' });
  assert.equal(await assignmentAvailable(), false);
  assert.deepEqual(await run(`window.desktop.offerFriendsRelayCandidate(${standbyPeer}, ${arbitraryToken})`), { status: 'locked' });
  assert.deepEqual(await run(`window.desktop.listFriendsStandbySendTarget(${standbyPeer}, ${arbitraryToken})`), { status: 'locked' });
  assert.deepEqual(await run(`window.desktop.sendFriendsStandbyText(${standbyPeer}, 'Synthetic locked text', ${arbitraryToken})`), { status: 'locked' });
  if (withStandbyScope) console.log('PASS production Main/preload backup Relay actions require exact friendship, token and foreground authority');
  assert.equal(attachmentDialogOpened, false, 'denied attachment requests do not open Save As');
  assert.equal(attachmentChooserOpened, false, 'denied outgoing attachment requests do not open the native chooser');

  console.log(`PASS Friends identity, contact card, setup ${withSetupPolicy ? 'with policy' : 'without policy'}, guarded message copy and attachment denial IPC with real main and preload`);
  clearTimeout(watchdog);
  app.exit(0);
}).catch(error => {
  clearTimeout(watchdog);
  console.error(error);
  app.exit(1);
});
