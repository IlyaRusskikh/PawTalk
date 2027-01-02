const { t } = require('../../../../shared/i18n.cjs');
const { app, BrowserWindow, ipcMain, session, Tray, Menu, nativeImage, powerMonitor, globalShortcut, net, safeStorage, clipboard, dialog, shell, Notification } = require('electron');
const { taskbarBadge } = require('./taskbar-badge.cjs');
const { appId, windowIdentity } = require('./app-identity.cjs');
if (process.platform === 'win32') app.setAppUserModelId(appId);
const { MembershipClient } = require('./membership-client.cjs');
const { MembershipLinks } = require('./membership-links.cjs');
const memberFetch=require('./membership-transport.cjs').membershipTransport(session,(...args)=>net.fetch(...args));
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { localInvitation, verifyInvitation, serverCertificate, connectionError } = require('./connection.cjs');
const { X509Certificate, randomUUID } = require('node:crypto');
const { externalLinkHandler } = require('./external-links.cjs');
const { serverURL, invitation } = require('./address.cjs');
const { diagnosticCommand } = require('./diagnostic-command.cjs');
// const { clientPerformance } = require('./client-performance.cjs');
const { SelfHost } = require('./selfhost.cjs');
const { HostCheck } = require('./host-check.cjs');
const { HostError, hostResult } = require('./host-errors.cjs');
const { CredentialStore } = require('./credentials.cjs');
const { FriendsIdentity } = require('./friends-identity.cjs');
const { FriendsDeviceIdentity } = require('./friends-device-identity.cjs');
const { registerFriendsRelaySelectionIPC } = require('./friends-relay-selection-ipc.cjs');
const { registerFriendsCommonCommunityHostPinIPC } = require('./friends-common-community-host-pin-ipc.cjs');
const { registerFriendsCommonCommunityStockIPC,
  registerFriendsCommonCommunityUnavailableIPC } = require('./friends-common-community-stock-ipc.cjs');
const { registerFriendsRelayEnrollmentIPC } = require('./friends-relay-enrollment-ipc.cjs');
const { registerFriendsRelayInvitationIPC } = require('./friends-relay-invitation-ipc.cjs');
const { FriendsRelayAdmissions } = require('./friends-relay-admissions.cjs');
const { publishFriendsRosterToAdmittedRelays } = require('./friends-roster-dissemination.cjs');
const { refreshCurrentFriendsOwnRoster } = require('./friends-native-own-roster-read.cjs');
const { createFriendsFirstDeviceSetup } = require('./friends-first-device-setup.cjs');
const { registerFriendsFirstDeviceSetupIPC } = require('./friends-first-device-setup-ipc.cjs');
const { registerFriendsDeviceRosterIPC } = require('./friends-device-roster-ipc.cjs');
const { registerFriendsOwnDeviceRelayIPC } = require('./friends-own-device-relay-ipc.cjs');
const { registerPersistentOwnDeviceTransportVoteIPC } = require('./friends-persistent-own-device-transport-ipc.cjs');
const { registerPersistentOwnDeviceContentVoteIPC } = require('./friends-persistent-own-device-content-ipc.cjs');
const { registerPersistentOwnPreviewTransferIPC } = require('./friends-persistent-own-preview-ipc.cjs');
const { registerPersistentOwnTextTransferIPC } = require('./friends-persistent-own-text-ipc.cjs');
const { registerTemporaryFriendsOwnDeviceSyncIPC } = require('./friends-temporary-own-device-ipc.cjs');
const { registerTemporaryFriendsRelationshipIPC } = require('./friends-temporary-relationship-ipc.cjs');
const { registerTemporarySiblingRenewalIPC } = require('./friends-temporary-sibling-renewal-ipc.cjs');
const { createNativeTemporarySiblingReactivation } = require('./friends-native-temporary-sibling-reactivation.cjs');
const { createNativeTemporarySiblingConsent } = require('./friends-native-temporary-sibling-consent.cjs');
const { createTemporarySiblingDispatcher } = require('./friends-temporary-sibling-dispatch.cjs');
const { createTemporarySiblingReceiptReconciler } = require('./friends-temporary-sibling-receipt.cjs');
const { createTemporarySiblingRevoker } = require('./friends-temporary-sibling-revocation.cjs');
const { createNativeTemporarySiblingSignalBootstrap, publishTemporarySiblingSignalPreKey } = require('./friends-temporary-sibling-signal.cjs');
const { createFriendsOwnDeviceRelayRuntime } = require('./friends-own-device-relay-runtime.cjs');
const { createFriendsOwnPresenceProvider } = require('./presence/friends-own-presence-provider.cjs');
const { createFriendsPresenceActivity } = require('./presence/friends-presence-activity.cjs');
const { contactPresenceMaxAgeMs } = require('./presence/dm-contact-presence-envelope.cjs');
const { registerFriendsOwnPresenceReviewIPC } = require('./friends-own-presence-review-ipc.cjs');
const { registerFriendsPresenceAssignmentIPC } = require('./friends-presence-assignment-ipc.cjs');
const { registerFriendsDeviceLinkIPC } = require('./friends-device-link-ipc.cjs');
const { registerFriendsRecoveryIPC } = require('./friends-recovery-ipc.cjs');
const { createFriendsFirstContactDispatch } = require('./friends-first-contact-dispatch.cjs');
const { registerFriendsFirstContactIPC } = require('./friends-first-contact-ipc.cjs');
const { createNativeFriendsTargetLookup } = require('./friends-native-target-lookup.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { createNativeFriendsFirstContactWorker } = require('./friends-native-first-contact-worker.cjs');
const { createNativeFriendsFirstContactReceiver } = require('./friends-native-first-contact-receiver.cjs');
const { createNativeFriendsRequestActions } = require('./friends-native-request-actions.cjs');
const { ensureFriendsSignalIdentity, inspectFriendsSignalIdentity } = require('./friends-signal-local-setup.cjs');
const { createFriendsOwnInvites } = require('./friends-own-invites.cjs');
const { registerFriendsOwnInviteIPC } = require('./friends-own-invite-ipc.cjs');
const { registerFriendsTemporaryOwnInviteIPC } = require('./friends-temporary-own-invite-ipc.cjs');
const { createFriendsTemporaryOwnInvites } = require('./friends-temporary-own-invites.cjs');
const { activateTemporaryFriendsReception, readTemporaryFriendsReception } = require('./friends-temporary-reception.cjs');
const { DMRosterCheckpointStore } = require('./dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('./dm-roster-reader.cjs');
const { createFriendsNativeConsentProvider } = require('./friends-native-consent-provider.cjs');
const { createOwnInteractiveAuthorPolicy } = require('./friends-own-interactive-author-policy.cjs');
const { createLifecycleControlPolicy } = require('./friends-lifecycle-control-policy.cjs');
const { createLocalLifecycleRosterArchive } = require('./friends-lifecycle-own-roster-archive.cjs');
const { archiveLifecycleRosterChainFromTransaction,
  confirmLifecycleRosterArchiveFromTransaction } = require('./friends-lifecycle-freshness.cjs');
const { createNativeTemporaryFriendsConsent } = require('./friends-native-temporary-consent.cjs');
const { createNativeTemporaryDirectRoute } = require('./friends-native-temporary-direct-route.cjs');
const { createNativeTemporaryPostAcceptChoice } = require('./friends-temporary-postaccept-choice.cjs');
const { createNativeTemporaryRendezvousSender } = require('./friends-native-temporary-rendezvous-sender.cjs');
const { createNativeTemporaryPostAcceptCandidate } = require('./friends-native-temporary-postaccept-candidate.cjs');
const { registerTemporaryPostAcceptIPC } = require('./friends-temporary-postaccept-ipc.cjs');
const { createNativeFriendsDirectOutbox } = require('./friends-native-direct-outbox.cjs');
const { createTemporaryFriendsDirectInbox } = require('./friends-temporary-direct-inbox.cjs');
const { bindTemporaryFriendsDelivery, readTemporaryTextSelectionFromTransaction } = require('./friends-temporary-direct-delivery.cjs');
const { createFriendsSiblingConsentReceiver, createFriendsAlternateConsentReceiver } = require('./friends-sibling-consent-receiver.cjs');
const { createNativeFriendsDirectMessaging } = require('./friends-native-direct-messaging.cjs');
const { openNativeStandbyCapability, loadNativeStandbyCapability, publishNativeStandbyCapability } = require('./friends-native-standby-capability.cjs');
const { friendsStandbyProposalCapability, friendsStandbyTextCapability } = require('./friends-read-receipt-capability.cjs');
const { createFriendsBadgeMonitor, registerFriendsBadgeIPC } = require('./friends-badges.cjs');
const { createFriendsWindowsNotifications } = require('./friends-windows-notifications.cjs');
const { createFriendsHistoryService, registerFriendsHistoryIPC } = require('./friends-history-service.cjs');
const { createFriendsTypingConversationDriver } = require('./friends-typing-conversation-driver.cjs');
const { registerFriendsTypingWindowBridge } = require('./friends-typing-window-bridge.cjs');
const { createFriendsRelayDiagnostics, isFriendsRelaySelectionMissing } = require('./friends-relay-diagnostics.cjs');
const { probeFriendsRelayCapabilities } = require('./friends-relay-capabilities.cjs');
const { validateFriendsInteractiveJournalLimits } = require('./friends-interactive-journal.cjs');
const { saveReceivedFriendsFile, previewReceivedFriendsFile, thumbnailReceivedFriendsFile } = require('./friends-received-file-store.cjs');
const { createFriendsVideoThumbnail } = require('./friends-video-thumbnail.cjs');
const { queueFriendsFileIntent, queueFriendsGalleryIntent, queueFriendsSelectedFileIntent, queueFriendsVoiceIntent,
  withSelectedFile } = require('./dm-outgoing-file-intent.cjs');
const { createFriendsGalleryDraft } = require('./friends-gallery-draft.cjs');
const { createFriendsLinkPreviewFetcher } = require('./friends-link-preview-fetch.cjs');
const { createFriendsSystemAccess, registerFriendsSystemAccessIPC } = require('./friends-system-access.cjs');
const { createPawLockController } = require('./paw-lock-controller.cjs');
const { createPawLockSettings } = require('./paw-lock-settings.cjs');
const { createPawLockProfileMigration } = require('./paw-lock-profile-migration.cjs');
const { createPawLockNativeAdapter } = require('./paw-lock-native-adapter.cjs');
const { shouldLoadPawHello } = require('./paw-lock-native-policy.cjs');
const { createPawLockAccess } = require('./paw-lock-access.cjs');
const { createFriendsProtectedClipboard } = require('./friends-protected-clipboard.cjs');
const { registerFriendsProfileDetailsIPC, loadFriendsProfileDetails } = require('./friends-profile-details.cjs');
const { dmProfilePayloadCeiling } = require('./dm-profile-envelope.cjs');
const { DMStorageKeyProvider, reauthorizedDMStorageId } = require('./dm-storage-keys.cjs');
const { createFriendsProtection, friendsContainerKind } = require('./friends-protection.cjs');
const { selectFriendsMessaging } = require('./friends-stock-messaging.cjs');
const { beginFriendsBesideCommunity } = require('./friends-startup-stage.cjs');
const { isExpectedFriendsDocument } = require('./friends-document-url.cjs');
const { runBoundedQuitCleanup } = require('./quit-cleanup.cjs');
const { openDMTransactionalState } = require('./dm-transactional-state.cjs');
const { initializeOriginalIndexEra } = require('./dm-interactive-outgoing.cjs');
const { Updater } = require('./updater.cjs');
const { UpdatePreferences } = require('./update-settings.cjs');
const { UpdateRooms } = require('./update-rooms.cjs');
const { confirmUpdateStarted } = require('./update-progress.cjs');
const { StartupSettings } = require('./startup.cjs');
const fs = require('node:fs');
const screenDiagnostics = !app.isPackaged || require('../../../../package.json').pawtalkScreenDiagnostics === true;
const { setLanguage } = require('../../../../shared/i18n.cjs');
let notificationCount = 0;
let friendsNotificationCount = 0;
function updateTaskbarBadge(count = notificationCount) {
  notificationCount = count;
  if (process.platform === 'win32' && win && !win.isDestroyed() && (win.isVisible() || win.isMinimized())) {
    const combined = count + friendsNotificationCount;
    const label = combined > 99 ? '99+' : combined;
    win.setOverlayIcon(taskbarBadge(nativeImage, combined), combined ? t('Новых сообщений: {0}', label) : '');
  }
}
let updater;
let updatePreferences;
let updateRooms;
let startup;
let language = 'ru';
let credentials;
let friendsHistory;
let friendsStartup;
let membershipClient,membershipLinks,membershipIPC;
const voiceSignal=new (require('./voice-signal.cjs').VoiceSignal)();
let pendingInvitation = '';
function acceptInvitation(args) {
  for (const address of args) {
    try {
      if (address.length <= 14000 && invitation(address)) {
        pendingInvitation = address.trim();
        send('invitation', pendingInvitation);
        break;
      }
    } catch { /* Ignore malformed external protocol arguments. */ }
  }
}
let hosting;
let hostedServerId;
const hostCheck = new HostCheck(app.isPackaged ? path.join(process.resourcesPath, 'diagnostics/check-selfhost.ps1') : path.join(__dirname, '../scripts/check-selfhost.ps1'));
const certificatePins = new Map();
function tlsOrigin(address){const url=new URL(address);if(url.protocol==='pawtalk:')return 'https://'+url.host;if(url.protocol==='wss:')url.protocol='https:';else if(url.protocol==='ws:')url.protocol='http:';return url.origin;}
function knownPin(address){return certificatePins.get(tlsOrigin(address));}
function safeNetFetch(address,options={}){
  const pin=knownPin(typeof address==='string'?address:address.url);
  return pin?memberFetch(address,{...options,pawtalkTLSFingerprint:pin}):net.fetch(address,options);
}
function trustInvitation(address) {
  const room = invitation(address);
  if (room) certificatePins.set(room.origin, room.fingerprint);
}
function certificateFingerprint(certificate) {
  try { return new X509Certificate(certificate.data).fingerprint256.replace(/:/g, '').toLowerCase(); } catch { return ''; }
}
let win, tray, native, quitting = false, duckTimer;
let keyConfig = { ptt: 0x05, mute: '', deafen: '' };
try { native = require(app.isPackaged ? path.join(process.resourcesPath, 'pawtalk.node') : '../native/build/Release/pawtalk.node'); } catch {}
let friendsDPAPI;
function loadFriendsDPAPI() {
  if (friendsDPAPI) return friendsDPAPI;
  try { friendsDPAPI = require(app.isPackaged ? path.join(process.resourcesPath, 'pawtalk_friends_dpapi.node')
    : '../native/friends-protection/build/Release/pawtalk_friends_dpapi.node'); } catch {}
  return friendsDPAPI;
}
let pawHello;
// A staged binary is only a qualified asset. Main must not offer Paw Lock in
// installed clients until interactive Hello acceptance explicitly enables it.
if (shouldLoadPawHello(app.isPackaged, require('../../../../package.json'))) {
  try { pawHello = require(app.isPackaged ? path.join(process.resourcesPath, 'pawtalk_hello.node')
    : '../native/build/Release/pawtalk_hello.node'); } catch {}
}
function friendsProtection(scope) {
  return createFriendsProtection({ native: friendsDPAPI, legacy: safeStorage, scope });
}
const devURL = process.env.PAWTALK_DEV_URL;
if (devURL && devURL !== 'http://127.0.0.1:5173') throw new Error('Invalid development URL');
function send(name, value) { if (win && !win.isDestroyed()) win.webContents.send(name, value); }
function refreshTray() {
  tray?.setContextMenu(Menu.buildFromTemplate([{ label: language === 'en' ? 'Open PawTalk' : t("Открыть PawTalk"), click: () => win.show() }, { label: language === 'en' ? 'Mute microphone' : t("Выключить микрофон"), click: () => send('action', 'force-mute') }, { type: 'separator' }, { label: language === 'en' ? 'Quit' : t("Выйти"), click: () => { quitting = true; app.quit(); } }]));
}
function restoreAudio() { clearTimeout(duckTimer); try { native?.setDucking(1); } catch {} }
function authorized(event) {
  if (event.sender !== win?.webContents || event.senderFrame !== win.webContents.mainFrame) throw new Error('Unauthorized IPC');
}

function configureFriendsHistory(identity, documentUrl, messaging, pawMigration, pawSettings, stage) {
  const ipcMain = stage.ipcMain;
  const messengerRoot = path.join(app.getPath('userData'), 'messenger');
  const reauthorizedDirectories = new Map();
  const nativePath = app.isPackaged
    ? path.join(process.resourcesPath, 'pawtalk_dm_storage.node')
    : path.join(__dirname, '../native/dm-storage/build/Release/pawtalk_dm_storage.node');
  const contents = win.webContents;
  const relayDevice = new FriendsDeviceIdentity({ credentials, friendsIdentity: identity });
  const rosterReader = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  const firstContact = messaging?.firstContactRequests;
  const nativeSignal = firstContact?.nativeSignal;
  const enableTemporaryFirstContact = messaging?.enableOwnInvites === true && Boolean(nativeSignal?.ordinaryPreKeys);
  const nativeAttachments = messaging?.fileOutbox ? undefined : nativeSignal?.attachments;
  const nativePreviewQualification = nativeAttachments?.previewQualification === true
    ? Object.freeze({ BrowserWindow, nativeImage, allowsIncoming: mayReceivePreview }) : undefined;
  const nativeInteractive = nativeSignal?.interactive;
  const textMutations = nativeSignal?.textMutations;
  const sharedPins = nativeSignal?.sharedPins;
  const sharedCommunity = nativeSignal?.sharedCommunity;
  const profileExchange = nativeSignal?.profileExchange;
  const routeDisclosure = nativeSignal?.routeDisclosure;
  const standbyText = nativeSignal?.standbyText;
  const attachmentDirectory = profileId => path.join(messengerRoot, reauthorizedDirectories.get(profileId) ?? profileId, 'media');
  let presence;
  const aggregatePresence = nativeSignal?.ownDeviceSync?.presence?.activityReports;
  const presenceActivity = profileExchange?.contactPresence && !aggregatePresence && createFriendsPresenceActivity({
    openPublication: input => presence?.openContactPublication(input),
  });
  const nativeContext = { ...nativeSignal, identity, devices: relayDevice, rosters: rosterReader };
  const lifecycleControl = nativeSignal?.directTextTTL && createLifecycleControlPolicy({
    deviceIdentity: relayDevice, rosters: rosterReader, readIdentity: () => identity.get(),
  });
  const publishStandbyCapability = (feature, scope) => publishNativeStandbyCapability({ ...nativeContext, ...scope, feature });
  const openStandbyCapability = (feature, scope) => openNativeStandbyCapability({ ...scope, feature });
  const consent = nativeSignal && createFriendsNativeConsentProvider({ credentials, friendsIdentity: identity,
    trackRevocations: true, ...(nativeSignal.openTLS && { openTLS: nativeSignal.openTLS }),
    lifecycleArchive: { archiveLifecycleRosterChainFromTransaction, confirmLifecycleRosterArchiveFromTransaction } });
  // Qualification only. No user or Relay input may enable predecessor writes.
  const enableReauthPredecessorCapture = false;
  // Requires a qualified installed HTTPS mux and an ordinary-delivery idle
  // contract covering messages, receipts and uploads. Both gates remain open.
  const enableLiveTyping = false;
  // Native qualification only. Stock and packaged Clients never run this lane.
  const enablePeerClosureControl = !app.isPackaged && nativeSignal?.enablePeerClosureControl === true;
  const direct = nativeSignal?.directTextTTL && createNativeFriendsDirectMessaging({
    api: nativeSignal.api, devices: relayDevice, consent, textTTL: nativeSignal.directTextTTL,
    lifecycleControl,
    enableTypingControl: enableLiveTyping,
    enablePeerClosureControl,
    enableTemporaryPostAcceptCarrier: enableTemporaryFirstContact,
    requireCompleteTextRoster: nativeSignal.requireCompleteTextRoster,
    enablePendingText: nativeSignal.requireCompleteTextRoster === true,
    enableSiblingBootstrap: nativeSignal.requireCompleteTextRoster === true,
    enableSiblingReceiptRecovery: nativeSignal.requireCompleteTextRoster === true,
    enableReadReceipts: true,
    enableReauthPredecessorCapture,
    probeRelayCandidate: probeFriendsRelayCapabilities,
    ...(nativeAttachments && { attachments: { ...nativeAttachments,
      ...(nativePreviewQualification && { previewQualification: nativePreviewQualification }),
      directory: attachmentDirectory, deferOriginals: true } }),
    ...(nativeInteractive && { interactive: nativeInteractive }),
    ...(textMutations && { textMutations }),
    ...(sharedPins && { sharedPins }),
    ...(sharedCommunity && { sharedCommunity }),
    ...(profileExchange && { profileExchange: { ...profileExchange,
      ...(profileExchange.contactPresence && { contactPresence: {
        ...profileExchange.contactPresence,
        open: aggregatePresence ? scope => presence?.openContactPublication(scope) : presenceActivity.open,
      } }),
    } }),
    ...(routeDisclosure && { routeDisclosure: { ...routeDisclosure, identity,
      ...(standbyText && {
        prepareCapability: scope => openStandbyCapability(friendsStandbyProposalCapability, scope),
        publishCapability: scope => publishStandbyCapability(friendsStandbyProposalCapability, scope),
      }),
    } }),
    ...(standbyText && { standbyText: { ...standbyText, async prepareCapability(scope) {
      if (scope.localOnly) return loadNativeStandbyCapability({ ...scope, feature: friendsStandbyTextCapability });
      await publishStandbyCapability(friendsStandbyTextCapability, scope);
      return openStandbyCapability(friendsStandbyTextCapability, scope);
    } } }),
  });
  const temporaryPostAcceptChoice = enableTemporaryFirstContact && direct &&
    createNativeTemporaryPostAcceptChoice({ ...nativeContext, membership: membershipClient });
  const temporaryRendezvousIssuer = temporaryPostAcceptChoice &&
    createNativeTemporaryRendezvousSender({ api: nativeSignal.api, identity, devices: relayDevice,
      choice: temporaryPostAcceptChoice, acquireCarrier: direct.acquireTemporaryPostAcceptCarrier });
  const temporaryPostAcceptCandidate = temporaryRendezvousIssuer &&
    createNativeTemporaryPostAcceptCandidate({ ...nativeContext, membership: membershipClient,
      choice: temporaryPostAcceptChoice, issuer: temporaryRendezvousIssuer,
      acquireCarrier: direct.acquireTemporaryPostAcceptCarrier });
  const temporaryDirect = enableTemporaryFirstContact && direct && createNativeTemporaryDirectRoute({
    ...nativeContext, membership: membershipClient, postAcceptCandidate: temporaryPostAcceptCandidate });
  const temporarySibling = temporaryDirect && nativeSignal?.ownDeviceSync &&
    createNativeTemporarySiblingConsent({ ...nativeContext, membership: membershipClient, temporaryDirect });
  const temporaryRenewal = temporarySibling &&
    createNativeTemporarySiblingReactivation({ ...nativeContext, membership: membershipClient });
  const prepareTemporarySiblingBootstrap = temporarySibling ? createNativeTemporarySiblingSignalBootstrap({
    api: nativeSignal.api, acquireRoute: temporaryDirect.acquireRoute,
  }) : undefined;
  const publishTemporarySiblingPreKey = temporarySibling ? scope => publishTemporarySiblingSignalPreKey({
    ...nativeContext, membership: membershipClient, ...scope, lifetimeMs: nativeSignal.ordinaryPreKeys.lifetimeMs,
    slots: nativeSignal.ordinaryPreKeys.pairsPerRelay,
  }) : undefined;
  const temporaryDelivery = temporaryDirect && bindTemporaryFriendsDelivery({ primary: { ...direct, ...messaging },
    temporary: createNativeFriendsDirectOutbox({ api: nativeSignal.api, devices: relayDevice,
      acquireRoute: temporaryDirect.acquireRoute, withTextRecipients: temporaryDirect.withTextRecipients,
      requireCompleteTextRoster: true, textTTL: nativeSignal.directTextTTL, temporaryRoute: true, prepareTemporarySiblingBootstrap,
      enableTemporaryPendingText: Boolean(prepareTemporarySiblingBootstrap) }),
    temporaryInbox: createTemporaryFriendsDirectInbox({ api: nativeSignal.api, devices: relayDevice,
      acquireRoute: temporaryDirect.acquireRoute, postAcceptCandidate: temporaryPostAcceptCandidate }),
  });
  const openAlternateConsentReceiver = () =>
    createFriendsAlternateConsentReceiver({ api: nativeSignal.api, identity, devices: relayDevice, rosters: rosterReader, consent,
      enableReauthPredecessorCapture });
  const nativeRequestActions = nativeSignal && (messaging.requestActions ?? createNativeFriendsRequestActions({ ...nativeContext,
    ...(enableTemporaryFirstContact && { membership: membershipClient }),
  }));
  const protectedMessaging = nativeSignal ? {
    ...direct,
    ...messaging,
    ...temporaryDelivery,
    ...(nativeSignal.autoStandbyTextQualification === true && direct?.standbyText?.stageExactNewText &&
      { autoStandbyTextQualification: true }),
    acceptedConsent: direct?.acceptedConsent ?? consent,
    ...(enableTemporaryFirstContact && { temporaryConsent: createNativeTemporaryFriendsConsent({ ...nativeContext, membership: membershipClient }) }),
    ...(temporarySibling && { openTemporarySiblingDispatcher: createTemporarySiblingDispatcher({
      identity, devices: relayDevice, rosters: rosterReader, sibling: temporarySibling,
      renewal: temporaryRenewal,
      publishReceiverPreKey: publishTemporarySiblingPreKey,
      reconcileReceipt: createTemporarySiblingReceiptReconciler({ api: nativeSignal.api, acquireRoute: temporaryDirect.acquireRoute }),
      revokeRetiredRoute: createTemporarySiblingRevoker({ ...nativeContext, membership: membershipClient }),
    }), onLocalRelationshipClosed: () => ownDeviceRelay?.wake() }),
    ...(typeof direct?.standbyText?.stage === 'function' && { stageStandby(input) {
      const { target, ...scope } = input;
      return direct.standbyText.stage(scope, { ...target, digest: target.authorizationDigest });
    } }),
    ...(nativeSignal.requireCompleteTextRoster && {
      openSiblingConsentReceiver: () =>
        createFriendsSiblingConsentReceiver({ api: nativeSignal.api, identity, devices: relayDevice, rosters: rosterReader, consent,
          enableReauthPredecessorCapture }),
      openAlternateConsentReceiver,
      openAlternateConsentWorker: openAlternateConsentReceiver,
    }),
    requestActions: nativeRequestActions,
    firstContactRequests: {
      openWorker: scope => createNativeFriendsFirstContactWorker({ ...nativeContext, ...scope, membership: membershipClient }),
      openReceiver: scope => createNativeFriendsFirstContactReceiver({ ...nativeContext, ...scope, membership: membershipClient,
        ...(typeof nativeRequestActions?.receivePreacceptEvent === 'function' && {
          receivePreacceptEvent: input => nativeRequestActions.receivePreacceptEvent(input) }),
        ...(enableTemporaryFirstContact && { listTemporaryRoutes: input =>
          readTemporaryFriendsReception({ storage: scope.storage, ...input }).catch(() => []) }),
        ...(stockQADiagnostics && { diagnose: (stage, code) => console.error('FRIENDS_STOCK_QA_REQUEST_INBOX', stage, code) }),
      }),
    },
  } : messaging;
  let documentReady = false;
  let foregroundRevision = 0;
  let transitionWindowRevision = 0;
  let galleryPickerOpen = false;
  let ownDeviceRelay;
  function isBound() {
    return !quitting && documentReady && win && !win.isDestroyed() && !contents.isDestroyed() && win.webContents === contents;
  }
  let access;
  const protectedClipboard = createFriendsProtectedClipboard(clipboard);
  stage.onAbort(() => protectedClipboard.clearIfUnchanged());
  function publishAccess(state) {
      if (!stage.active()) return;
      try {
        if (isBound()) contents.send('friends-system-access-changed', state);
      } catch {
        // Navigation and shutdown can replace the bound renderer.
      }
      if (state === 'available') queueMicrotask(() => {
        if (!stage.active()) return;
        badges.refresh();
        void toasts.refresh();
        void history.resumeOutbox();
        ownDeviceRelay?.wake();
      });
  }
  const systemAccess = createFriendsSystemAccess({
    platform: process.platform, powerMonitor, isBound,
    attachListener: (event, handler) => stage.listen(powerMonitor, event, handler),
    detachListener() { /* The startup stage owns staged and published listeners. */ },
    onBlocked() { access?.onSystemRestriction(); },
    publish(state) { publishAccess(access ? access.status() : state); },
  });
  stage.onAbort(() => systemAccess.dispose());
  const pawWindowId = randomUUID();
  const pawSessionId = randomUUID();
  const stockQADiagnostics = app.isPackaged && process.argv.includes('--friends-stock-qa-visible') &&
    process.env.GITHUB_ACTIONS === 'true' && process.env.CI === 'true' &&
    process.env.PAWTALK_FRIENDS_STOCK_QA === 'qualified-native-candidate';
  const firstContactAttempts = [];
  const resolutionAttempts = [];
  const ear14PolicyDiagnostics = app.isPackaged && process.argv.includes('--ear14-qa-policy') &&
    process.env.GITHUB_ACTIONS === 'true' && process.env.CI === 'true' &&
    process.env.PAWTALK_EAR14_POLICY_QA === '1';
  const loggedStockQAPolicies = new Set();
  function logStockQAPolicy(state) {
    const report = JSON.stringify(state);
    if (loggedStockQAPolicies.has(report) || loggedStockQAPolicies.size >= 16) return;
    loggedStockQAPolicies.add(report);
    console.error('FRIENDS_STOCK_QA_POLICY', report);
  }
  const pawLock = createPawLockController({
    adapter: createPawLockNativeAdapter({ native: pawHello, getWindow: () => win, windowId: pawWindowId }),
    idleSeconds: () => powerMonitor.getSystemIdleTime(), systemAccess,
    onRevoke() { access?.revokeTransition(); },
  });
  stage.onAbort(() => pawLock.dispose());
  access = createPawLockAccess({ systemAccess, lock: pawLock, migration: pawMigration, settings: pawSettings,
    scope: { window: pawWindowId, session: pawSessionId },
    focused: () => isBound() && win.isVisible() && !win.isMinimized() && win.isFocused(),
    waitForFocus: () => new Promise(resolve => {
      if (!isBound() || win.isFocused()) { resolve(); return; }
      const target = win;
      function settle() {
        clearTimeout(timer);
        target.removeListener('focus', settle);
        target.removeListener('closed', settle);
        resolve();
      }
      const timer = setTimeout(settle, 30_000);
      target.once('focus', settle);
      target.once('closed', settle);
    }),
    onBlocked() { void protectedClipboard.clearIfUnchanged(); toasts.clear(); revokeHistory(); },
    publish: publishAccess,
    onPolicyLoad: stockQADiagnostics ? logStockQAPolicy : ear14PolicyDiagnostics
      ? state => console.error('EAR14_POLICY', JSON.stringify(state)) : undefined,
  });
  stage.onAbort(() => access.dispose());
  const openStore = async (profileId, initialize) => {
    if (process.platform !== 'win32' || !fs.existsSync(nativePath)) return null;
    const linkedDeviceId = await identity.readReauthorizedDevice(profileId);
    let directoryId = null;
    if (linkedDeviceId) {
      directoryId = reauthorizedDMStorageId(profileId, linkedDeviceId);
      reauthorizedDirectories.set(profileId, directoryId);
    } else {
      reauthorizedDirectories.delete(profileId);
    }
    const selectedKeys = new DMStorageKeyProvider({ root: messengerRoot,
      safeStorage: friendsProtection(`storage:${profileId}${directoryId ? `:${directoryId}` : ''}`),
      directoryId, newProtection: true });
    const store = await openDMTransactionalState({ keyProvider: selectedKeys, native: require(nativePath), profileId, initialize });
    if (initialize && store) {
      try { await initializeOriginalIndexEra(store, profileId); }
      catch (error) { await store.close(); throw error; }
    }
    return store;
  };
  function mayRead() {
    return isBound() && win.isVisible() && !win.isMinimized() && win.isFocused() && access.status() === 'available';
  }
  function mayReceivePreview() {
    // The protected receiver stores authenticated JPEG bytes even while its
    // window is behind another app. Renderer access still requires mayRead().
    return isBound() && access.status() === 'available';
  }
  const galleryEnabled = nativeAttachments?.relayGalleryCapability === true || typeof nativeAttachments?.readGalleryCapability === 'function';
  const galleryDraft = galleryEnabled && createFriendsGalleryDraft({
    openSelectedFile: withSelectedFile,
    async pickSources({ signal }) {
      const target = win;
      galleryPickerOpen = true;
      try {
        const result = await dialog.showOpenDialog(target, { title: t('Добавить вложение'), properties: ['openFile', 'multiSelections'],
          filters: [{ name: 'PNG, JPEG, WebP, MP4, WebM', extensions: ['png', 'jpg', 'jpeg', 'webp', 'mp4', 'webm'] }] });
        await new Promise(resolve => setImmediate(resolve));
        if (!mayRead() && !signal.aborted && win === target && !target.isDestroyed()) {
          await new Promise(resolve => {
            function settle() {
              clearTimeout(timer);
              target.removeListener('focus', settle);
              signal.removeEventListener('abort', settle);
              resolve();
            }
            const timer = setTimeout(settle, 750);
            target.once('focus', settle);
            signal.addEventListener('abort', settle, { once: true });
          });
        }
        signal.throwIfAborted();
        return result.canceled ? null : result.filePaths;
      } finally { galleryPickerOpen = false; }
    },
  });
  function captureForeground() {
    const revision = foregroundRevision;
    const confirm = () => {
      if (revision !== foregroundRevision || !mayRead()) throw new Error('FRIENDS_CONTACT_CARD_UNAVAILABLE');
    };
    confirm();
    return confirm;
  }
  function publishFriendsActivity() {
    try {
      if (!contents.isDestroyed()) contents.send('friends-directory-changed');
    } catch { /* Navigation or shutdown can replace the renderer. */ }
  }
  const toasts = createFriendsWindowsNotifications({ Notification, platform: process.platform, mayShow: mayRead, captureForeground,
    title: () => 'PawTalk', body: () => t('Новое личное сообщение'),
    markReadLabel: () => t('Пометить как прочитанное'),
    readTarget: target => history.readNotificationTarget(target, toasts.capabilities().markRead),
    markRead: (target, current) => history.markNotificationRead(target, current),
    async focusForClick() {
      if (!isBound() || access.status() !== 'available') return false;
      const target = win;
      if (target.isMinimized()) target.restore();
      target.show();
      target.focus();
      if (mayRead()) return true;
      return new Promise(resolve => {
        function settle() {
          clearTimeout(timer);
          target.removeListener('focus', settle);
          resolve(win === target && mayRead());
        }
        const timer = setTimeout(settle, 750);
        target.once('focus', settle);
      });
    },
    openConversation({ peerId, messageId }) {
      if (mayRead()) contents.send('friends-notification-open', { peerId, messageId });
    },
  });
  stage.onAbort(() => toasts.clear());
  ipcMain.handle('friends-windows-notification-capabilities', event => { authorized(event); return toasts.capabilities(); });
  const badges = createFriendsBadgeMonitor({
    mayRead,
    readSnapshot: canRead => history.readBadgeSnapshot(canRead),
    publish(counts) {
      friendsNotificationCount = counts?.unreadMessages ?? 0;
      try { updateTaskbarBadge(); } catch { /* The native window can close during badge updates. */ }
      try {
        if (!contents.isDestroyed()) contents.send('friends-badges-changed', counts);
      } catch { /* Navigation or shutdown can replace the renderer. */ }
    },
    onActivityChanged: publishFriendsActivity,
  });
  stage.onAbort(() => badges.clear());
  let typingBridge;
  const history = createFriendsHistoryService({
    readIdentity: () => identity.getMessagingIdentity(),
    enableTypingPriorityCandidate: enableLiveTyping,
    enablePeerClosureControl,
    signLifecycleClosure: (entry, requireCurrent) => relayDevice.signLifecycleClosure(entry,
      { rosters: rosterReader, requireCurrent }),
    openStore: profileId => openStore(profileId, false),
    initializeStore: profileId => openStore(profileId, true),
    mayRead,
    onTypingControl(notification) { typingBridge?.wake(notification); },
    onBadgeChanged() {
      badges.refresh();
      return toasts.refresh();
    },
    onNotificationCandidate: toasts.offer,
    onTimelineChanged: publishFriendsActivity,
    ...(stockQADiagnostics && { onTextOutboxAttempt(stage, code) {
      if (/^[a-z0-9-]{1,32}$/u.test(stage) && /^[A-Za-z0-9_-]{1,64}$/u.test(code)) {
        console.error('FRIENDS_STOCK_QA_TEXT', stage, code);
      }
    } }),
    ...(stockQADiagnostics && { onFileOutboxAttempt(stage, code) {
      if (/^[a-z0-9-]{1,32}$/u.test(stage) && /^[A-Za-z0-9_-]{1,64}$/u.test(code)) {
        console.error('FRIENDS_STOCK_QA_FILE', stage, code);
      }
    } }),
    ...(stockQADiagnostics && { onFileInboxAttempt(stage, code) {
      if (/^[a-z0-9-]{1,32}$/u.test(stage) && /^[A-Za-z0-9_-]{1,64}$/u.test(code)) {
        console.error('FRIENDS_STOCK_QA_INBOX_FILE', stage, code);
      }
    } }),
    ...(stockQADiagnostics && { onResolutionAttempt(stage, code) {
      if (/^[a-z0-9-]{1,32}$/u.test(stage) && /^[A-Za-z0-9_-]{1,64}$/u.test(code)) {
        console.error('FRIENDS_STOCK_QA_RESOLUTION', stage, code);
        try {
          resolutionAttempts.push(`${Date.now()} ${stage} ${code}`);
          if (resolutionAttempts.length > 24) resolutionAttempts.shift();
          fs.writeFileSync(path.join(app.getPath('userData'), 'friends-resolution-status.qa'),
            resolutionAttempts.join('\n') + '\n', { mode: 0o600 });
        } catch { /* QA observation cannot affect the protected outbox. */ }
      }
    } }),
    ...(stockQADiagnostics && { onFirstContactAttempt(status) {
      if (!/^[a-z0-9-]{1,48}$/u.test(status)) return;
      try {
        firstContactAttempts.push(`${Date.now()} ${status}`);
        if (firstContactAttempts.length > 24) firstContactAttempts.shift();
        fs.writeFileSync(path.join(app.getPath('userData'), 'friends-first-contact-status.qa'),
          firstContactAttempts.join('\n') + '\n', { mode: 0o600 });
      } catch { /* QA observation cannot affect the protected outbox. */ }
    } }),
    messaging: protectedMessaging,
    fetchLinkPreview: createFriendsLinkPreviewFetcher(),
    readOwnProfileDetails: profileId => loadFriendsProfileDetails(credentials, profileId),
    readRelayDiagnostics: createFriendsRelayDiagnostics({ devices: relayDevice, consent: consent ?? protectedMessaging?.acceptedConsent,
      listStandbyTarget: direct?.standbyText?.listSendTarget }),
    readRelaySelectionDevice: profileId => relayDevice.get(profileId),
    async readRelaySelectionMissing(tx, scope) {
      if (!await isFriendsRelaySelectionMissing(tx, scope)) return false;
      if (!temporaryDirect || !scope.requireCurrent()) return true;
      const { profileId, peerId, device } = scope;
      const temporaryText = await readTemporaryTextSelectionFromTransaction(tx, { storage: { transaction: work => work(tx) },
        localProfileId: profileId, localDeviceId: device.deviceId, peerProfileId: peerId, nowMs: Date.now() });
      return temporaryText ? 'temporary-text' : true;
    },
    attachmentFiles: {
      directory: attachmentDirectory,
      async pick(originalName) {
        const name = originalName.replace(/[<>:"/\\|?*\x00-\x1f\x7f\p{Bidi_Control}]/gu, '_').replace(/[. ]+$/, '').trimStart();
        const reserved = /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³]|conin\$|conout\$)(?:[. ]|$)/iu;
        const result = await dialog.showSaveDialog(win, { title: t('Сохранить файл'),
          defaultPath: name && !reserved.test(name) ? name : 'attachment' });
        if (result.canceled) return null;
        if (typeof result.filePath !== 'string' || !path.isAbsolute(result.filePath)) throw new Error('Invalid Friends save destination');
        // Let the parent receive its native focus event after the dialog closes.
        await new Promise(resolve => setImmediate(resolve));
        return result.filePath;
      },
      async pickSource() {
        const result = await dialog.showOpenDialog(win, { title: t('Добавить вложение'), properties: ['openFile'] });
        if (result.canceled) return null;
        if (result.filePaths.length !== 1 || !path.isAbsolute(result.filePaths[0])) throw new Error('Invalid Friends source file');
        await new Promise(resolve => setImmediate(resolve));
        return result.filePaths[0];
      },
      save: input => saveReceivedFriendsFile({ ...input, protectedRoot: messengerRoot }),
      preview: previewReceivedFriendsFile,
      thumbnail: input => thumbnailReceivedFriendsFile(input, nativeImage, work => createFriendsVideoThumbnail({ BrowserWindow, ...work })),
      queue: queueFriendsFileIntent,
      queueVoice: queueFriendsVoiceIntent,
      ...(galleryDraft && { galleryDraft, persistGalleryDraft: true, queueGallery: queueFriendsGalleryIntent, queueSelected: queueFriendsSelectedFileIntent }),
    },
  });
  stage.onAbort(() => history.close());
  const typingReady = enableLiveTyping && Boolean(direct && nativeSignal?.api &&
    typeof history.typingOrdinaryIdle === 'function' &&
    typeof history.qualifyTypingOrdinaryIdle === 'function');
  const typingDriver = typingReady && createFriendsTypingConversationDriver({ api: nativeSignal.api,
    direct, ordinaryIdle: () => history.typingOrdinaryIdle() === true,
    qualifyOrdinaryIdle: () => history.qualifyTypingOrdinaryIdle() });
  typingBridge = registerFriendsTypingWindowBridge({ ipcMain, authorized, mayRead, contents,
    history, openCurrent: typingDriver ? input => typingDriver.openCurrent(input) : async () => null,
    enabled: Boolean(typingReady) });
  stage.onAbort(() => typingBridge.dispose());
  let clearFirstContactPreview;
  let clearOwnInvitePreview;
  let clearTemporaryOwnInvites;
  let clearOwnDeviceRelayPreview;
  let clearOwnPresenceReview;
  let clearRelayInvitationPreview;
  function revokeHistory({ preserveGallery = false } = {}) {
    foregroundRevision++;
    typingBridge?.revoke();
    clearFirstContactPreview?.();
    clearOwnInvitePreview?.();
    clearTemporaryOwnInvites?.();
    clearOwnDeviceRelayPreview?.();
    clearOwnPresenceReview?.();
    clearRelayInvitationPreview?.();
    void ownDeviceRelay?.stop();
    badges.clear();
    void history.invalidate({ preserveGallery });
    try {
      if (!contents.isDestroyed()) contents.send('friends-history-cleared');
    } catch {
      // A crashed or replaced renderer has no history view left to clear.
    }
  }
  function revokeDocument() {
    transitionWindowRevision++;
    documentReady = false;
    toasts.clear();
    access.invalidate();
    revokeHistory();
  }
  stage.listen(win, 'blur', () => { transitionWindowRevision++; revokeHistory({ preserveGallery: galleryPickerOpen }); });
  for (const event of ['hide', 'minimize', 'close']) stage.listen(win, event, () => { transitionWindowRevision++; revokeHistory(); });
  stage.listen(win, 'focus', () => {
    access.refresh();
    if (mayRead()) void history.resumeOutbox();
  });
  for (const event of ['show', 'restore']) stage.listen(win, event, () => {
    void history.resumeOutbox();
    ownDeviceRelay?.wake();
  });
  stage.listen(contents, 'did-start-navigation', details => {
    if (details.isMainFrame && !details.isSameDocument) revokeDocument();
  });
  stage.listen(contents, 'did-finish-load', () => {
    documentReady = isExpectedFriendsDocument(contents.getURL(), documentUrl);
    access.refresh();
    if (stockQADiagnostics) console.error('FRIENDS_STOCK_QA_DOCUMENT', JSON.stringify({
      event: 'did-finish-load', documentReady, bound: isBound(), access: access.status(),
      expectedUrl: documentUrl, actualUrl: contents.getURL() }));
  });
  stage.listen(contents, 'render-process-gone', revokeDocument);
  stage.listen(contents, 'destroyed', () => {
    revokeDocument();
    access.dispose();
  });
  const ownInviteCodes = messaging?.enableOwnInvites === true;
  function captureTransitionWindow(event) {
    authorized(event);
    if (!mayRead()) throw new Error('PAW_ACCESS_CLOSED');
    const revision = transitionWindowRevision;
    return () => {
      authorized(event);
      if (revision !== transitionWindowRevision || !isBound() || !win.isVisible() ||
          win.isMinimized() || !win.isFocused()) throw new Error('PAW_ACCESS_CLOSED');
    };
  }
  registerFriendsSystemAccessIPC({ ipcMain, authorized, access, identity, clipboard: protectedClipboard, captureForeground,
    canQueueFirstContact: Boolean(firstContact), ownInviteCodes,
    onIdentityChanged: () => access.reload() });
  ipcMain.handle('paw-lock-unlock', async (event, ...args) => {
    authorized(event);
    if (args.length) throw new Error('PAW_LOCK_INVALID_INPUT');
    const result = await access.unlock();
    authorized(event);
    return result;
  });
  ipcMain.handle('paw-lock-repair', async (event, ...args) => {
    authorized(event);
    if (args.length) throw new Error('PAW_LOCK_INVALID_INPUT');
    const result = await access.repair();
    authorized(event);
    return result;
  });
  ipcMain.handle('paw-lock-settings-get', async (event, ...args) => {
    authorized(event);
    if (args.length) throw new Error('PAW_LOCK_INVALID_INPUT');
    const result = await access.configuration();
    authorized(event);
    return result;
  });
  ipcMain.handle('paw-lock-settings-change', async (event, ...args) => {
    authorized(event);
    const request = args.length === 1 ? args[0] : null;
    if (!request || typeof request !== 'object' || Array.isArray(request) ||
        Reflect.ownKeys(request).sort().join(',') !== 'enabled,idleMinutes' ||
        typeof request.enabled !== 'boolean' || ![1, 5, 15, 30, null].includes(request.idleMinutes)) {
      throw new Error('PAW_LOCK_INVALID_INPUT');
    }
    const result = await access.change({ enabled: request.enabled, idleMinutes: request.idleMinutes });
    authorized(event);
    return result;
  });
  ipcMain.handle('paw-lock-manual', (event, ...args) => {
    authorized(event);
    if (args.length) throw new Error('PAW_LOCK_INVALID_INPUT');
    const confirm = access.capture();
    confirm();
    return access.manualLock();
  });
  ipcMain.handle('paw-lock-signin-settings', async (event, ...args) => {
    authorized(event);
    if (args.length || process.platform !== 'win32') return false;
    await shell.openExternal('ms-settings:signinoptions');
    authorized(event);
    return true;
  });
  const withRelaySelection = work => history.withRelaySelectionAccess(profileId => relayDevice.get(profileId), work);
  const ownPresence = nativeSignal?.ownDeviceSync?.presence;
  const localPresenceIssuer = ownPresence?.assignmentTTL === undefined ? undefined : {
    canIssue: input => withPresenceAssignment(input, args => identity.canIssuePresencePublisher(args)),
    preview: input => withPresenceAssignment(input, args => identity.previewPresencePublisherAssignment(args)),
    async apply(input) {
      const result = await withPresenceAssignment(input, args => identity.applyPresencePublisherAssignment(args));
      if (result?.status === 'assigned') ownDeviceRelay?.wake();
      return result;
    },
  };
  function withPresenceAssignment(input, work) {
    return withRelaySelection(scope => {
      const requireCurrent = () => input.requireCurrent() && scope.requireCurrent();
      return scope.profileId === input.profileId && requireCurrent() ? work({
        ...input, storage: scope.storage, assignmentTTL: ownPresence.assignmentTTL,
        devices: relayDevice, rosters: rosterReader, requireCurrent,
      }) : null;
    });
  }
  presence = ownPresence && createFriendsOwnPresenceProvider({
    identity, devices: relayDevice, rosters: rosterReader, withAccess: withRelaySelection,
    readPublisherProof: localPresenceIssuer ? input => identity.readPresencePublisher(input) : ownPresence.readPublisherProof,
    requestTTL: ownPresence.requestTTL, publisherHandoff: Boolean(localPresenceIssuer), activityReports: ownPresence.activityReports,
    ...(aggregatePresence && { preparePresenceProjection: scope => ownDeviceRelay?.preparePresenceProjection(scope) }),
    onQueued: () => { ownDeviceRelay?.wake(); },
    onActivityCommitted: direct?.profileExchange?.noteContactActivity,
  });
  registerFriendsProfileDetailsIPC({ ipcMain, authorized, captureDocument: captureCurrentDocument,
    captureForeground, identity, credentials, presencePolicy: presence?.profilePolicy });
  const interactiveAuthor = createOwnInteractiveAuthorPolicy({ lifecycleControl,
    interactive: nativeInteractive, direct });
  if (nativeSignal?.ownDeviceSync) ownDeviceRelay = createFriendsOwnDeviceRelayRuntime({
    withAccess: work => history.withOwnDeviceRelayAccess(profileId => relayDevice.get(profileId), work),
    identity, devices: relayDevice, rosters: rosterReader, api: nativeSignal.api,
    policy: { ...nativeSignal.ownDeviceSync,
      ...(interactiveAuthor && { interactiveAuthor }) }, presence, mayRun: mayRead,
    temporaryOwnDevice: { membership: membershipClient, onRelationshipClosed: history.ownRelationshipClosed } });
  if (ownDeviceRelay) stage.onAbort(() => ownDeviceRelay.stop());
  if (nativeSignal?.ownDeviceSync) registerTemporaryFriendsOwnDeviceSyncIPC({
    ipcMain, authorized, captureDocument: captureCurrentDocument, captureForeground, withSelectionAccess: withRelaySelection,
    identity, devices: relayDevice, rosters: rosterReader, membership: membershipClient, deviceNames: credentials,
    listOriginals: direct?.interactiveOutbox?.listLocalAuthoredSourcesFromTransaction,
    onChanged(peerDeviceId) { ownDeviceRelay?.wake(peerDeviceId); },
    async confirmTransfer({ role, peerId, peerDeviceId, episodeId, rowCount, category, messageId }) {
      const thumbnail = category === 'thumbnail';
      const interactive = category === 'poll' || category === 'checklist';
      const title = t(thumbnail ? 'Подтвердить перенос миниатюры' : interactive
        ? category === 'poll' ? 'Подтвердить перенос событий опросов' : 'Подтвердить перенос событий чек-листов'
        : 'Подтвердить перенос текстовой истории');
      const result = await dialog.showMessageBox(win, { type: 'question', title,
        message: t(interactive ? role === 'sender'
          ? 'Передавать новые оригинальные события этой категории из выбранного диалога своему устройству? История без исходного авторского пути не восстанавливается.'
          : 'Принимать новые оригинальные события этой категории из выбранного диалога от устройства-автора? История без исходного авторского пути не восстанавливается.'
          : thumbnail ? role === 'sender'
          ? 'Передать выбранную миниатюру этого диалога своему устройству? Оригинал файла не переносится.'
          : 'Принять одну миниатюру, выбранную на другом устройстве, из этого диалога? Оригинал файла не переносится.'
          : role === 'sender' ? 'Передать выбранную текстовую историю этого диалога своему устройству?'
            : 'Принять текстовую историю этого диалога со своего устройства?'),
        detail: [t('ID устройства') + ' ' + peerDeviceId, t('ID контакта') + ' ' + peerId,
          t('Эпизод дружбы') + ' ' + episodeId,
          ...(messageId ? [t('ID сообщения') + ' ' + messageId] : []),
          ...(rowCount !== null ? [t('Строк истории') + ' ' + rowCount] : [])].join('\n'),
        buttons: [t('Отмена'), title], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
    async confirmChoice({ action, deviceId, name }) {
      const approve = action !== 'revoke';
      const title = t(approve ? 'Подтвердить синхронизацию в комнате' : 'Остановить синхронизацию в комнате');
      const result = await dialog.showMessageBox(win, {
        type: 'question', title, message: t(approve
          ? action === 'approve-friendship'
            ? 'Разрешить перенос доказательств дружбы и её закрытия с этим устройством до закрытия комнаты? История и псевдоним требуют отдельного согласия.'
            : action === 'approve-text-history'
              ? 'Разрешить перенос выбранной текстовой истории с этим устройством до закрытия комнаты? Миниатюры, опросы и чек-листы требуют отдельного согласия.'
            : action === 'approve-thumbnail'
              ? 'Разрешить перенос выбранных миниатюр с этим устройством до закрытия комнаты? Текстовая история, опросы и чек-листы требуют отдельного согласия.'
            : 'Разрешить перенос псевдонима с этим устройством до закрытия комнаты? Дружба, история и другие категории требуют отдельного согласия.'
          : 'Закрыть синхронизацию с этим устройством в этой комнате?'),
        detail: [name, t('ID устройства') + ' ' + deviceId].filter(Boolean).join('\n'),
        buttons: [t('Отмена'), title], cancelId: 0, defaultId: 0, noLink: true,
      });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
  });
  if (temporarySibling) registerTemporaryFriendsRelationshipIPC({
    ipcMain, authorized, captureDocument: captureCurrentDocument, captureForeground,
    withAccess: work => history.withOwnDeviceRelayAccess(profileId => relayDevice.get(profileId), work),
    identity, devices: relayDevice, rosters: rosterReader, membership: membershipClient, api: nativeSignal.api,
    sibling: temporarySibling, onInstalled: publishFriendsActivity,
    async confirm(peerId) {
      const title = t('Подтвердить друга на этом устройстве');
      const result = await dialog.showMessageBox(win, { type: 'question', title,
        message: t('Разрешить этому контакту обмен личными сообщениями с этим устройством в текущей комнате?'),
        detail: peerId, buttons: [t('Отмена'), title], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
  });
  if (temporaryRenewal) registerTemporarySiblingRenewalIPC({
    ipcMain, authorized, captureDocument: captureCurrentDocument, captureForeground,
    withAccess: work => history.withOwnDeviceRelayAccess(profileId => relayDevice.get(profileId), work),
    renewal: temporaryRenewal, onInstalled: publishFriendsActivity,
    async confirm({ peerId, peerDeviceId }) {
      const title = t('Подтвердить восстановление доставки');
      const result = await dialog.showMessageBox(win, { type: 'question', title,
        message: t('Возобновить доставку новых личных сообщений с этим устройством в текущей комнате?'),
        detail: [t('ID контакта') + ' ' + peerId, t('ID устройства') + ' ' + peerDeviceId,
          t('На втором устройстве тоже потребуется подтверждение.')].join('\n'),
        buttons: [t('Отмена'), title], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
  });
  clearOwnPresenceReview = registerFriendsOwnPresenceReviewIPC({ ipcMain, authorized, captureDocument: captureCurrentDocument,
    captureForeground, captureAccess: access.capture, identity, devices: relayDevice, rosters: rosterReader, provider: presence });
  registerFriendsPresenceAssignmentIPC({ ipcMain, authorized, captureDocument: captureCurrentDocument,
    captureForeground, captureAccess: access.capture, issuer: localPresenceIssuer,
    async confirmAssignment({ targetDeviceId, startsAtMs, expiresAtMs }) {
      const action = t('Назначить устройство для статуса');
      const formatDate = value => new Date(value).toLocaleString(language === 'ru' ? 'ru-RU' : 'en-US');
      const result = await dialog.showMessageBox(win, { type: 'question', title: action, message: action,
        detail: [t('ID устройства') + ' ' + targetDeviceId, t('Начало назначения') + ' ' + formatDate(startsAtMs),
          t('Окончание назначения') + ' ' + formatDate(expiresAtMs)].join('\n'),
        buttons: [t('Отмена'), action], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
  });
  clearOwnDeviceRelayPreview = registerFriendsOwnDeviceRelayIPC({ ipcMain, authorized, captureDocument: captureCurrentDocument,
    captureForeground, captureAccess: access.capture, withSelectionAccess: withRelaySelection, identity, devices: relayDevice, rosters: rosterReader,
    contentVoteEnabled: nativeSignal?.ownDeviceSync?.persistentContentTransport === true,
    readStatus: ownDeviceRelay?.status,
    onChanged(peerDeviceId) { ownDeviceRelay?.wake(peerDeviceId); },
    async confirmChoice({ route, peerDeviceId }) {
      const action = t('Выбрать Relay для устройства');
      const detail = [t('ID устройства-получателя') + ' ' + peerDeviceId, t('Адрес Relay') + ' ' + route.origin,
        t('ID Relay') + ' ' + route.relayId, t('Поколение Relay') + ' ' + route.generationId,
        t('Отпечаток TLS') + ' ' + route.tlsFingerprint].join('\n');
      const result = await dialog.showMessageBox(win, { type: 'question', title: action, message: action, detail,
        buttons: [t('Отмена'), t('Выбрать Relay')], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
  });
  registerPersistentOwnDeviceTransportVoteIPC({ ipcMain, authorized, captureDocument: captureCurrentDocument,
    captureForeground, withSelectionAccess: withRelaySelection, identity, devices: relayDevice, rosters: rosterReader,
    enabled: nativeSignal?.ownDeviceSync?.persistentContentTransport === true,
    async confirmVote({ terms, digest, route, peerDeviceId, localDeviceId }) {
      const title = t('Подтвердить транспорт для переноса данных');
      const expiry = new Date(terms.confirmUntilMs).toLocaleString(language === 'ru' ? 'ru-RU' : 'en-US');
      const result = await dialog.showMessageBox(win, { type: 'question', title, message: title,
        detail: [t('Оба устройства должны отдельно подтвердить эту точную пару. Данные не переносятся до отдельного согласия на категорию и диалог.'),
          t('Ваше устройство') + ' ' + localDeviceId, t('Другое устройство') + ' ' + peerDeviceId,
          t('Адрес Relay') + ' ' + route.origin, t('ID Relay') + ' ' + terms.relayId,
          t('Поколение Relay') + ' ' + terms.generationId, t('Отпечаток TLS') + ' ' + route.tlsFingerprint,
          t('Контрольный код') + ' ' + digest, t('Срок подтверждения') + ' ' + expiry].join('\n'),
        buttons: [t('Отмена'), t('Подтвердить')], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
  });
  registerPersistentOwnDeviceContentVoteIPC({ ipcMain, authorized, captureDocument: captureCurrentDocument,
    captureForeground, withSelectionAccess: withRelaySelection, identity, devices: relayDevice,
    rosters: rosterReader, enabled: nativeSignal?.ownDeviceSync?.persistentContentTransport === true,
    onChanged(peerDeviceId) { ownDeviceRelay?.wake(peerDeviceId); },
    async confirmVote({ terms, approvalDigest, peerDeviceId }) {
      const title = t('Разрешить перенос данных своему устройству');
      const result = await dialog.showMessageBox(win, { type: 'question', title, message: title,
        detail: [t('Оба устройства должны отдельно подтвердить эту категорию и диалог.'),
          t('Категория') + ' ' + terms.category, t('ID контакта') + ' ' + terms.peerId,
          t('Эпизод дружбы') + ' ' + terms.episodeId,
          t('Другое устройство') + ' ' + peerDeviceId,
          t('ID Relay') + ' ' + terms.relayId,
          t('Контрольный код') + ' ' + approvalDigest].join('\n'),
        buttons: [t('Отмена'), t('Подтвердить')], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
  });
  registerPersistentOwnPreviewTransferIPC({ ipcMain, authorized, captureDocument: captureCurrentDocument,
    captureForeground, withSelectionAccess: withRelaySelection, identity, devices: relayDevice,
    rosters: rosterReader, enabled: nativeSignal?.ownDeviceSync?.persistentContentTransport === true,
    onChanged(peerDeviceId) { ownDeviceRelay?.wake(peerDeviceId); },
    async confirmTransfer({ role, peerId, messageId, peerDeviceId, episodeId }) {
      const title = t(role === 'sender' ? 'Передать выбранную миниатюру своему устройству' :
        'Принять миниатюру со своего устройства');
      const result = await dialog.showMessageBox(win, { type: 'question', title, message: title,
        detail: [t('Оригинал файла не переносится. Оба устройства должны отдельно разрешить эту категорию и диалог.'),
          t('Другое устройство') + ' ' + peerDeviceId, t('ID контакта') + ' ' + peerId,
          t('Эпизод дружбы') + ' ' + episodeId,
          ...(messageId ? [t('ID сообщения') + ' ' + messageId] : [])].join('\n'),
        buttons: [t('Отмена'), t('Подтвердить')], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
  });
  registerPersistentOwnTextTransferIPC({ ipcMain, authorized, captureDocument: captureCurrentDocument,
    captureForeground, withSelectionAccess: withRelaySelection, identity, devices: relayDevice,
    rosters: rosterReader, enabled: nativeSignal?.ownDeviceSync?.persistentContentTransport === true,
    onChanged(peerDeviceId) { ownDeviceRelay?.wake(peerDeviceId); },
    async confirmTransfer({ role, peerId, peerDeviceId, episodeId, rowCount }) {
      const title = t(role === 'sender' ? 'Передать текстовую историю своему устройству' :
        'Принять текстовую историю со своего устройства');
      const result = await dialog.showMessageBox(win, { type: 'question', title, message: title,
        detail: [t('Оба устройства отдельно разрешили эту категорию и диалог. История переносится без ключей собеседника и старых Signal-сессий.'),
          t('Другое устройство') + ' ' + peerDeviceId,
          t('ID контакта') + ' ' + peerId, t('Эпизод дружбы') + ' ' + episodeId,
          ...(rowCount !== null ? [t('Строк истории') + ' ' + rowCount] : [])].join('\n'),
        buttons: [t('Отмена'), t('Подтвердить')], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
  });
  registerFriendsDeviceRosterIPC({ ipcMain, authorized, captureDocument: captureCurrentDocument,
    captureForeground, identity, devices: relayDevice, rosters: rosterReader, deviceNames: credentials,
    writerTransfer: {
      credentials,
      async confirm({ role, profileId, profileKey, targetDeviceId, expectedRosterHead, transferFingerprint, retry }) {
        const title = t(role === 'recipient' ? 'Принять право обновлять реестр Paw'
          : retry ? 'Повторно показать код передачи' : 'Передать право обновлять реестр Paw');
        const instructions = role === 'recipient' ? t('Сверьте код сверки с прежним автором реестра, прежде чем принять право обновлять реестр.')
          : retry ? t('Передайте этот код только выбранному устройству.')
            : t('После подтверждения это устройство сразу потеряет право обновлять реестр. Отменить передачу нельзя.');
        const detail = [instructions, ...(transferFingerprint ? ['', t('Код сверки устройств'), transferFingerprint.match(/.{8}/g).join(' ')] : []),
          '', t('ID профиля'), profileId, t('Открытый ключ профиля'), profileKey,
          t('ID устройства-получателя'), targetDeviceId, t('Текущая ревизия реестра'), expectedRosterHead].join('\n');
        const result = await dialog.showMessageBox(win, { type: 'warning', title, message: title, detail,
          buttons: [t('Отмена'), t(role === 'recipient' ? 'Код совпадает' : retry ? 'Показать код' : 'Подтвердить передачу')],
          cancelId: 0, defaultId: 0, noLink: true });
        await new Promise(resolve => setImmediate(resolve));
        return result.response === 1;
      },
      onAccepted: publishFriendsActivity,
    },
    refreshRoster: request => withRelaySelection(async scope => {
      const { profileId, localDeviceId, storage, signal } = scope;
      const requireCurrent = () => request.requireCurrent() && scope.requireCurrent();
      if (profileId !== request.profileId || !requireCurrent()) return null;
      const admissions = new FriendsRelayAdmissions({ storage, profileId });
      const lifecycleArchive = createLocalLifecycleRosterArchive({ storage, localProfileId: profileId });
      let status = null;
      let cursor = null;
      do {
        const page = await admissions.listCurrentRoutes({ deviceId: localDeviceId, cursor, requireCurrent, signal });
        if (!page) return null;
        for (const route of page.routes) {
          if (!requireCurrent()) return null;
          const result = await refreshCurrentFriendsOwnRoster({ identity, devices: relayDevice, rosters: rosterReader,
            admissions, profileId, localDeviceId, route, requireCurrent, signal, lifecycleArchive });
          if (result?.status === 'updated') status = 'updated';
          else if (result?.status === 'unchanged' && !status) status = 'unchanged';
        }
        cursor = page.nextCursor;
      } while (cursor !== null && requireCurrent());
      if (!requireCurrent()) return null;
      if (status === 'updated') {
        publishFriendsActivity();
        ownDeviceRelay?.wake();
      }
      return status;
    }),
    renewRoster: request => withRelaySelection(async scope => {
      const { profileId, expectedRosterHead, requireCurrent: foreground } = request;
      const requireCurrent = () => foreground() && scope.requireCurrent();
      if (scope.profileId !== profileId || !requireCurrent()) return null;
      const localDeviceId = scope.localDeviceId;
      const nowMs = Date.now();
      const policy = messaging?.readFirstDeviceRosterPolicy?.();
      if (!Number.isSafeInteger(policy?.rosterLifetimeMs) || !Number.isSafeInteger(policy?.writerLifetimeMs) ||
          policy.rosterLifetimeMs < 1 || policy.rosterLifetimeMs > 30 * 60_000 ||
          policy.writerLifetimeMs < policy.rosterLifetimeMs || policy.writerLifetimeMs > 40 * 60_000) return null;
      const lifecycleArchive = createLocalLifecycleRosterArchive({ storage: scope.storage, localProfileId: profileId });
      const renewed = await identity.renewLocalRoster({ profileId, expectedRosterHead,
        expiresAtMs: nowMs + policy.rosterLifetimeMs, writerValidUntilMs: nowMs + policy.writerLifetimeMs,
        devices: relayDevice, rosters: rosterReader, lifecycleArchive, requireCurrent });
      if (!renewed || !requireCurrent()) return null;
      ownDeviceRelay?.wake();
      publishFriendsActivity();
      const admissions = new FriendsRelayAdmissions({ storage: scope.storage, profileId });
      let cursor = null;
      let complete = true;
      let pending = 0;
      let quarantined = 0;
      do {
        const page = await publishFriendsRosterToAdmittedRelays({ identity, devices: relayDevice, rosters: rosterReader,
          admissions, profileId, localDeviceId, expectedRosterHead: renewed.rosterHead,
          cursor, requireCurrent, signal: scope.signal });
        if (!page) { complete = false; break; }
        pending += page.pending;
        quarantined += page.quarantined;
        cursor = page.nextCursor;
      } while (cursor !== null && requireCurrent());
      return { status: complete && requireCurrent() && pending === 0 && quarantined === 0
        ? 'renewed' : 'renewed-pending', rosterHead: renewed.rosterHead };
    }),
    publishRoster: request => withRelaySelection(async scope => {
      const { profileId, localDeviceId, expectedRosterHead } = request;
      const requireCurrent = () => request.requireCurrent() && scope.requireCurrent();
      if (scope.profileId !== profileId || scope.localDeviceId !== localDeviceId || !requireCurrent()) return null;
      const admissions = new FriendsRelayAdmissions({ storage: scope.storage, profileId });
      const totals = { accepted: 0, pending: 0, quarantined: 0 };
      let cursor = null;
      do {
        const page = await publishFriendsRosterToAdmittedRelays({ identity, devices: relayDevice, rosters: rosterReader,
          admissions, profileId, localDeviceId, expectedRosterHead, cursor, requireCurrent, signal: scope.signal });
        if (!page) return null;
        totals.accepted += page.accepted;
        totals.pending += page.pending;
        totals.quarantined += page.quarantined;
        cursor = page.nextCursor;
      } while (cursor !== null && requireCurrent());
      return requireCurrent() ? totals : null;
    }),
    async confirmRevocation({ targetDeviceId }) {
      const action = t('Отозвать устройство Paw');
      const result = await dialog.showMessageBox(win, { type: 'warning', title: action, message: action,
        detail: [targetDeviceId, '', t('Другие устройства и Relay применят отзыв после получения обновлённого реестра.')].join('\n'),
        buttons: [t('Отмена'), t('Отозвать устройство')], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
  });
  registerFriendsDeviceLinkIPC({ ipcMain, authorized, captureDocument: captureCurrentDocument,
    captureForeground, identity, devices: relayDevice, rosters: rosterReader,
    async confirmPair({ role, profileId, fingerprint }) {
      const action = t(role === 'writer' ? 'Добавить устройство Paw' : 'Подключить профиль Paw');
      const compare = fingerprint.match(/.{8}/g).join(' ');
      const result = await dialog.showMessageBox(win, { type: 'question', title: action, message: action,
        detail: [t('Сравните код сверки на обоих устройствах.'), compare, '', t('ID профиля'), profileId].join('\n'),
        buttons: [t('Отмена'), t('Код совпадает')], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
    async onLinked(event, profileId) {
      let verifyWindow;
      try { verifyWindow = captureTransitionWindow(event); } catch { /* Native link still requires a policy refresh. */ }
      const verifyAccess = await access.reloadForTransition(profileId);
      publishFriendsActivity();
      void ownDeviceRelay?.stop().then(() => ownDeviceRelay.wake());
      if (!verifyAccess || !verifyWindow || (await identity.get())?.profileId !== profileId) return null;
      verifyWindow();
      verifyAccess();
      void history.resumeOutbox();
      return () => { verifyWindow(); verifyAccess(); };
    },
  });
  registerFriendsRecoveryIPC({ ipcMain, authorized, captureDocument: captureCurrentDocument,
    captureForeground, identity, readRecoveryClipboard: () => protectedClipboard.readText(),
    async showRecoveryCode({ code, profileId, requireDocument }) {
      const title = t('Код восстановления Paw');
      const result = await dialog.showMessageBox(win, { type: 'info', title, message: title,
        detail: [t('Храните этот код отдельно. Он даёт право восстановить профиль Paw.'), '', code, '',
          t('ID профиля'), profileId, '', t('При копировании код может остаться в истории буфера обмена.')].join('\n'),
        buttons: [t('Закрыть'), t('Скопировать код восстановления')], cancelId: 0, defaultId: 0, noLink: true });
      if (result.response !== 1) return;
      await new Promise(resolve => setImmediate(resolve));
      requireDocument();
      captureForeground();
      await protectedClipboard.writeText(code);
    },
    async confirmRecovery(profileId) {
      const title = t('Восстановить профиль Paw');
      const result = await dialog.showMessageBox(win, { type: 'question', title, message: title,
        detail: [t('ID профиля'), profileId, '',
          t('Код восстановит профиль. Для переписки потребуется авторизовать это устройство отдельно.')].join('\n'),
        buttons: [t('Отмена'), t('Восстановить профиль')], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
    async onRecovered(event, profileId) {
      let verifyWindow;
      try { verifyWindow = captureTransitionWindow(event); } catch { /* Recovery still requires a policy refresh. */ }
      const verifyAccess = await access.reloadForTransition(profileId);
      publishFriendsActivity();
      if (!verifyAccess || !verifyWindow || (await identity.get())?.profileId !== profileId) return null;
      verifyWindow();
      verifyAccess();
      return () => { verifyWindow(); verifyAccess(); };
    },
  });
  registerFriendsBadgeIPC({ ipcMain, authorized, badges });
  let relayPromptForeground;
  function captureCurrentDocument(event) {
    const verifyAccess = access.capture();
    return () => { authorized(event); verifyAccess(); };
  }
  let setupForeground;
  const signalSetup = nativeSignal && {
    async readSignalStatus({ profileId, deviceId, requireCurrent }) {
      try {
        const result = await history.inspectSignalSetup(profileId, async (store, storeCurrent) => {
          if (!requireCurrent() || !storeCurrent()) return { status: 'locked' };
          const status = await store.transaction(tx => inspectFriendsSignalIdentity(nativeSignal.api, tx, { profileId, deviceId }));
          return { status: requireCurrent() && storeCurrent() ? status : 'locked' };
        });
        return result.status === 'storage-uninitialized' ? 'missing' : result.status;
      } catch {
        return 'recovery-required';
      }
    },
    async prepareSignal({ profileId, rosterHead, allowCreate, requireCurrent }) {
      if (!requireCurrent()) return { status: 'locked' };
      if (allowCreate) {
        const initialized = await history.initialize();
        if (initialized.status !== 'initialized') return { status: initialized.status === 'locked' ? 'locked' : 'unavailable' };
      }
      return await withRelaySelection(async scope => {
        const current = () => requireCurrent() && scope.requireCurrent();
        if (scope.profileId !== profileId || !current()) return null;
        const root = await identity.get();
        const local = await relayDevice.get(profileId);
        if (!current() || root?.profileId !== profileId || local?.deviceId !== scope.localDeviceId) return null;
        const input = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId: local.deviceId, nowMs: Date.now() };
        const proof = await rosterReader.readStoredProof(input);
        if (!proof || !current()) return null;
        return rosterReader.useCurrentDevice({ ...input, proof, nowMs: Date.now() }, device => {
          const authorized = () => current() && Date.now() < device.expiresAtMs;
          if (device.rosterHead !== rosterHead || device.deviceKey !== local.deviceKey || !authorized()) return null;
          return ensureFriendsSignalIdentity({ api: nativeSignal.api, storage: scope.storage, profileId, deviceId: local.deviceId,
            allowCreate, requireCurrent: authorized });
        });
      }) ?? { status: requireCurrent() ? 'unavailable' : 'locked' };
    },
  };
  registerFriendsFirstDeviceSetupIPC({ ipcMain, authorized, captureForeground, captureDocument: captureCurrentDocument,
    setup: createFriendsFirstDeviceSetup({ identity, devices: relayDevice, rosters: rosterReader,
      readPolicy: messaging?.readFirstDeviceRosterPolicy, ...signalSetup }),
    async confirmSetup({ profileId, expiresAtMs, writerValidUntilMs }) {
      setupForeground = foregroundRevision;
      const action = t('Подготовить это устройство');
      const formatDate = value => new Date(value).toLocaleString(language === 'ru' ? 'ru-RU' : 'en-US');
      const result = await dialog.showMessageBox(win, { type: 'question', title: action, message: action,
        detail: [t('ID профиля') + ' ' + profileId, t('Реестр устройств действует до') + ' ' + formatDate(expiresAtMs),
          t('Полномочия автора реестра действуют до') + ' ' + formatDate(writerValidUntilMs)].join('\n'),
        buttons: [t('Отмена'), action], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
    onCompleted(status) {
      if (status === 'ready') void history.resumeOutbox();
      if (setupForeground === foregroundRevision || !mayRead()) return;
      const message = status === 'ready' ? 'Устройство Friends подготовлено.'
        : status === 'roster-expired' ? 'Срок действия реестра устройств истёк.'
        : status === 'recovery-required' ? 'Для этого профиля требуется восстановление устройства.'
        : 'Не удалось подготовить устройство Friends.';
      void dialog.showMessageBox(win, { type: 'info', message: t(message) }).catch(() => {});
    },
  });
  clearOwnInvitePreview = registerFriendsOwnInviteIPC({ ipcMain, authorized, captureForeground, captureDocument: captureCurrentDocument,
    withSelectionAccess: withRelaySelection,
    service: ownInviteCodes ? createFriendsOwnInvites({ identity, devices: relayDevice, rosters: rosterReader,
      ...(stockQADiagnostics && { diagnose: (stage, code) => console.error('FRIENDS_STOCK_QA_OWN_INVITE', stage, code) }) }) : null });
  clearTemporaryOwnInvites = registerFriendsTemporaryOwnInviteIPC({ ipcMain, authorized, captureForeground,
    captureDocument: captureCurrentDocument, withSelectionAccess: withRelaySelection, activateReception: activateTemporaryFriendsReception,
    service: enableTemporaryFirstContact ? createFriendsTemporaryOwnInvites({ ...nativeContext, membership: membershipClient }) : null,
    onIssued() { void history.resumeOutbox(); },
  });
  let firstContactForeground;
  const nativeTargetLookup = firstContact && createNativeFriendsTargetLookup({ identity, devices: relayDevice,
    rosters: rosterReader, membership: membershipClient });
  clearFirstContactPreview = registerFriendsFirstContactIPC({ ipcMain, authorized, captureForeground, captureDocument: captureCurrentDocument,
    withSelectionAccess: withRelaySelection,
    dispatch: firstContact && createFriendsFirstContactDispatch({ identity,
      resolveAdmission: input => input.temporaryRoom || !firstContact.resolveAdmission
        ? nativeTargetLookup(input) : firstContact.resolveAdmission(input),
      async inspectTemporaryRoute({ serverId, scope, requireCurrent }) {
        if (!enableTemporaryFirstContact) return null;
        const lease = await acquireTemporaryRoomRoute({ serverId, profileId: scope.profileId, deviceId: scope.localDeviceId,
          identity, devices: relayDevice, rosters: rosterReader, membership: membershipClient, storage: scope.storage,
          signal: scope.signal, requireCurrent: () => requireCurrent() && scope.requireCurrent?.() !== false });
        if (!lease) return null;
        const { route, endpointId, authorityId } = lease;
        lease.release();
        return { route, endpointId, authorityId };
      },
      readOwnDevice: profileId => relayDevice.get(profileId),
      ...(stockQADiagnostics && { diagnose: (stage, code) => console.error('FRIENDS_STOCK_QA_FIRST_CONTACT', stage, code) }) }),
    async confirmRequest({ peerProfileId, route, serverId }) {
      firstContactForeground = foregroundRevision;
      const action = t('Отправить запрос в друзья');
      const result = await dialog.showMessageBox(win, { type: 'question', title: action, message: action,
        detail: [t('ID профиля') + ' ' + peerProfileId, ...(serverId ? [t('ID Community') + ' ' + serverId] : []),
          t('Адрес Relay') + ' ' + route.origin,
          t('ID Relay') + ' ' + route.relayId, t('Поколение Relay') + ' ' + route.generationId,
          t('Отпечаток TLS') + ' ' + route.tlsFingerprint].join('\n'),
        buttons: [t('Отмена'), action], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
    onQueued() { void history.resumeOutbox(); },
    onCompleted(status) {
      if (firstContactForeground === foregroundRevision || !mayRead()) return;
      const message = status === 'queued' ? 'Запрос в друзья добавлен в очередь.'
        : status === 'expired' ? 'Срок действия запроса истёк. Проверьте карточку и код.' : 'Не удалось добавить запрос в очередь.';
      void dialog.showMessageBox(win, { type: 'info', message: t(message) }).catch(() => {});
    },
  });
  registerFriendsRelaySelectionIPC({ ipcMain, authorized, captureForeground, captureDocument: captureCurrentDocument,
    withSelectionAccess: withRelaySelection, copyReport: text => protectedClipboard.writeText(text),
    onPolicyChanged() {
      void history.resumeOutbox();
      ownDeviceRelay?.wake();
    },
    async confirmChoice({ operation, peerProfileId, route }) {
      relayPromptForeground = foregroundRevision;
      const remove = operation === 'revoke';
      const action = remove ? t('Отозвать выбор Relay') : t('Выбрать Relay');
      const result = await dialog.showMessageBox(win, { type: 'question', title: action, message: action,
        detail: [t('ID профиля') + ' ' + peerProfileId, t('Адрес Relay') + ' ' + route.origin,
          t('ID Relay') + ' ' + route.relayId, t('Поколение Relay') + ' ' + route.generationId,
          t('Отпечаток TLS') + ' ' + route.tlsFingerprint].join('\n'),
        buttons: [t('Отмена'), action], cancelId: 0, defaultId: 0, noLink: true });
      // Native confirmation may blur the parent. Its fresh foreground is
      // checked when the protected lease is reacquired, as with Save As.
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
    onChanged(status) {
      void history.resumeOutbox();
      if (relayPromptForeground === foregroundRevision || !mayRead()) return;
      // A blur clears the renderer's preview, so report only generic success.
      void dialog.showMessageBox(win, { type: 'info',
        message: t(status === 'selected' ? 'Выбор Relay сохранён.' : 'Выбор Relay отозван.') }).catch(() => {});
    },
  });
  registerFriendsCommonCommunityHostPinIPC({ ipcMain, authorized, captureForeground,
    captureDocument: captureCurrentDocument, withSelectionAccess: withRelaySelection, membership: membershipClient });
  // Only the build-authored unpublished QA profile or a trusted development
  // provider supplies this capability. The ordinary production policy omits it.
  if (sharedCommunity && direct?.sharedCommunityRoutes) {
    registerFriendsCommonCommunityStockIPC({ ipcMain, authorized, captureForeground,
      captureDocument: captureCurrentDocument, withSelectionAccess: withRelaySelection,
      identity, devices: relayDevice, rosters: rosterReader, membership: membershipClient,
      direct, async confirm({ peerId, scope, state }) {
        const action = state === 'revoked' ? t('Отозвать показ общих Community') : t('Показывать подтверждённые общие Community');
        const result = await dialog.showMessageBox(win, { type: 'question', title: action,
          message: action, detail: [t('ID профиля') + ' ' + peerId,
            t('ID сервера') + ' ' + scope.serverId,
            t('ID Relay') + ' ' + scope.relayId].join('\n'),
          buttons: [t('Отмена'), action], cancelId: 0, defaultId: 0, noLink: true });
        await new Promise(resolve => setImmediate(resolve));
        return result.response === 1;
      } });
  } else registerFriendsCommonCommunityUnavailableIPC({ ipcMain, authorized });
  let enrollmentForeground;
  let relayInvitationForeground;
  clearRelayInvitationPreview = registerFriendsRelayInvitationIPC({
    ipcMain, authorized, captureForeground, captureDocument: captureCurrentDocument, withSelectionAccess: withRelaySelection,
    identity, devices: relayDevice, rosters: rosterReader,
    ...(stockQADiagnostics && { diagnose: (stage, code) => console.error('FRIENDS_STOCK_QA_ADMISSION', stage, code) }),
    async confirmInvitation({ route, profileId }) {
      relayInvitationForeground = foregroundRevision;
      const action = t('Принять приглашение Relay');
      const result = await dialog.showMessageBox(win, { type: 'question', title: action,
        message: t('Сверьте отпечаток TLS с оператором Relay перед подключением.'),
        detail: [t('ID профиля') + ' ' + profileId, t('Адрес Relay') + ' ' + route.origin,
          t('ID Relay') + ' ' + route.relayId, t('Поколение Relay') + ' ' + route.generationId,
          t('Отпечаток TLS') + ' ' + route.tlsFingerprint].join('\n'),
        buttons: [t('Отмена'), action], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
    onChanged(status) {
      if (status !== 'unavailable') {
        void history.resumeOutbox();
        ownDeviceRelay?.wake();
      }
      if (relayInvitationForeground === foregroundRevision || !mayRead()) return;
      const message = status === 'roster-pending' ? 'Допуск к Relay получен. Актуальность реестра устройств пока не подтверждена.'
        : status === 'already-admitted' ? 'Допуск к Relay уже есть.'
        : status === 'admitted' ? 'Допуск к Relay получен.' : 'Не удалось получить допуск к Relay.';
      void dialog.showMessageBox(win, { type: 'info', message: t(message) }).catch(() => {});
    },
  });
  registerFriendsRelayEnrollmentIPC({
    ipcMain, authorized, captureForeground, captureDocument: captureCurrentDocument, withSelectionAccess: withRelaySelection,
    identity, devices: relayDevice, rosters: rosterReader, membership: membershipClient, enableTemporaryFirstContact,
    async confirmTemporaryEnrollment({ profileId, serverId, origin, tlsFingerprint }) {
      const action = t('Подключить временный Relay');
      const result = await dialog.showMessageBox(win, { type: 'question', title: action,
        message: t('Профиль Friends будет связан с вашим членством в этом Community для доступа к Relay.'),
        detail: [t('Адрес Relay') + ' ' + origin, t('ID профиля') + ' ' + profileId,
          t('ID Community') + ' ' + serverId, t('Отпечаток TLS') + ' ' + tlsFingerprint,
          t('Очередь Relay хранится в памяти и очищается при закрытии комнаты.')].join('\n'),
        buttons: [t('Отмена'), action], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
    async confirmEnrollment({ profileId, serverId, route }) {
      enrollmentForeground = foregroundRevision;
      const action = t('Запросить допуск к Relay');
      const result = await dialog.showMessageBox(win, { type: 'question', title: action,
        message: t('Профиль Friends будет связан с вашим членством в этом Community для доступа к Relay.'),
        detail: [t('Адрес Relay') + ' ' + route.origin, t('ID профиля') + ' ' + profileId, t('ID Community') + ' ' + serverId,
          t('ID Relay') + ' ' + route.relayId, t('Поколение Relay') + ' ' + route.generationId,
          t('Отпечаток TLS') + ' ' + route.tlsFingerprint].join('\n'),
        buttons: [t('Отмена'), action], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
    onChanged(status) {
      if (status !== 'unavailable') void history.resumeOutbox();
      if (enrollmentForeground === foregroundRevision || !mayRead()) return;
      const message = status === 'roster-pending' ? 'Допуск к Relay получен. Актуальность реестра устройств пока не подтверждена.'
        : status === 'already-admitted' ? 'Допуск к Relay уже есть.'
        : status === 'admitted' ? 'Допуск к Relay получен.' : 'Не удалось получить допуск к Relay.';
      void dialog.showMessageBox(win, { type: 'info', message: t(message) }).catch(() => {});
    },
  });
  registerTemporaryPostAcceptIPC({ ipcMain, authorized, captureForeground,
    captureDocument: captureCurrentDocument, withSelectionAccess: withRelaySelection,
    identity, devices: relayDevice, rosters: rosterReader, membership: membershipClient,
    choice: temporaryPostAcceptChoice, issuer: temporaryRendezvousIssuer,
    candidate: temporaryPostAcceptCandidate, openTLS: nativeSignal?.openTLS,
    async confirmChoice({ serverId, peerId, peerDeviceId }) {
      const action = t('Подключить друга через временный Relay');
      const result = await dialog.showMessageBox(win, { type: 'question', title: action, message: action,
        detail: [t('ID Community') + ' ' + serverId, t('ID контакта') + ' ' + peerId,
          t('ID устройства') + ' ' + peerDeviceId,
          t('Доставка откроется после подтверждения на обоих устройствах.')].join('\n'),
        buttons: [t('Отмена'), action], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
    onChanged() { void history.resumeOutbox(); },
  });
  registerFriendsHistoryIPC({ ipcMain, authorized, history, clipboard: protectedClipboard,
    ...(galleryDraft && { captureGalleryDocument(event) {
      const verify = captureCurrentDocument(event);
      return { window: win, document: event.senderFrame, foreground: mayRead, confirm() {
        try { verify(); return true; } catch { return false; }
      } };
    } }),
    onPawActivity(actionCurrent) {
      if (!presenceActivity && !presence?.recordPawActivity) return;
      const activityAtMs = Date.now();
      void withRelaySelection(async scope => {
        const requireCurrent = () => scope.requireCurrent() && actionCurrent();
        if (!requireCurrent()) return;
        const input = { ...scope, deviceId: scope.localDeviceId, requireCurrent };
        if (presenceActivity && await presenceActivity.record(input, activityAtMs).catch(() => false) && requireCurrent()) {
          direct?.profileExchange?.noteContactActivity(scope.profileId);
        }
        if (requireCurrent() && presence?.recordPawActivity) await presence.recordPawActivity(input, activityAtMs);
      }).catch(() => {});
    },
    async confirmRelayCandidate({ peerId, route }) {
      const action = t('Подтвердить резервный Relay');
      const result = await dialog.showMessageBox(win, { type: 'question', title: action, message: action,
        detail: [t('ID профиля') + ' ' + peerId, t('Адрес Relay') + ' ' + route.origin,
          t('ID Relay') + ' ' + route.relayId, t('Поколение Relay') + ' ' + route.generationId,
          t('Отпечаток TLS') + ' ' + route.tlsFingerprint].join('\n'),
        buttons: [t('Отмена'), action], cancelId: 0, defaultId: 0, noLink: true });
      await new Promise(resolve => setImmediate(resolve));
      return result.response === 1;
    },
    captureAttachmentDocument(event) {
      // System access tracks lock/suspend and document replacement, while
      // ordinary modal blur retires only the history foreground lease.
      const verifyDocument = captureCurrentDocument(event);
      const originalForeground = foregroundRevision;
      const confirm = () => {
        try {
          verifyDocument();
          return true;
        } catch {
          return false;
        }
      };
      return { confirm, notify(status, method) {
        if (foregroundRevision === originalForeground || !confirm() || !mayRead()) return;
        if (method === 'queueAttachment') {
          const queued = status === 'queued';
          void dialog.showMessageBox(win, { type: queued ? 'info' : 'error',
            message: queued ? t('Зашифрованное сообщение сохранено на этом устройстве и ждёт отправки.') :
              t('Не удалось сохранить файл.') }).catch(() => {});
          return;
        }
        const saved = status === 'saved';
        void dialog.showMessageBox(win, { type: saved ? 'info' : 'error',
          message: saved ? t('Файл сохранён.') : t('Не удалось сохранить файл.') }).catch(() => {});
      } };
    },
  });
  return Object.freeze({ ...history, initializePawLock: () => access.reload(), activateFriends() {
    // The Community document may have finished loading while OS storage was still pending.
    documentReady = !contents.isDestroyed() && !contents.isLoadingMainFrame() &&
      isExpectedFriendsDocument(contents.getURL(), documentUrl);
    access.refresh();
    if (stockQADiagnostics) console.error('FRIENDS_STOCK_QA_DOCUMENT', JSON.stringify({
      event: 'activate', documentReady, bound: isBound(), access: access.status(),
      expectedUrl: documentUrl, actualUrl: contents.getURL() }));
  } });
}

function registerIPC() {
  require('./screen-capture.cjs').registerScreenCapture({ ipcMain, session: session.defaultSession, authorized, getWindow: () => win, native });
  if (screenDiagnostics) {
    const directory = path.join(app.getPath('userData'), 'diagnostics');
    const file = path.join(directory, 'screen-share.jsonl');
    const events = new Set(['request', 'captured', 'video-published', 'audio-published', 'start-failed', 'start-cancelled',
      'capture-video-ended', 'capture-video-muted', 'capture-video-unmuted', 'capture-audio-ended', 'publish-gate-closed',
      'sdk-video-unpublished', 'sdk-audio-unpublished', 'manual-stop', 'picker-closed', 'voice-state', 'permissions-changed',
      'transport-disconnected', 'encryption-failed', 'server-voice-lost', 'voice-reset', 'voice-reconnect',
      'remote-video-subscribed', 'remote-video-unsubscribed', 'remote-video-muted', 'remote-video-unmuted', 'key-paused', 'key-resumed',
      'key-update-started', 'key-update-finished', 'peer-key-pending', 'sender-stats', 'viewer-stats', 'video-priority-changed']);
    const statsLimits = { width: 16384, height: 16384, fps: 1000, captureFps: 1000, framesDropped: 1e9,
      freezeCount: 1e9, freezeMs: 1e9, packetsLost: 1e9, durationMs: 600000,
      videoBytes: Number.MAX_SAFE_INTEGER, videoFrames: 1e9, qpSum: Number.MAX_SAFE_INTEGER };
    const limitations = new Set(['none', 'cpu', 'bandwidth', 'other']);
    const codecs = new Set(['video/VP8', 'video/VP9', 'video/H264', 'video/H265', 'video/AV1']);
    const flags = ['connected', 'encrypted', 'protectedReady', 'publishAllowed', 'videoAllowed', 'audioAllowed',
      'videoLive', 'videoMuted', 'audioLive', 'pending', 'keyPending', 'keyUpdating', 'transportUnverified'];
    const errors = new Set(['AbortError', 'NotAllowedError', 'NotFoundError', 'NotReadableError', 'OverconstrainedError',
      'SecurityError', 'InvalidStateError', 'TrackInvalidError', 'PublishTrackError', 'ConnectionError', 'Error']);
    const states = new Set(['connecting', 'connected', 'reconnecting', 'signalReconnecting', 'disconnected']);
    let limitStart = 0, count = 0;
    ipcMain.handle('screen-share-diagnostic', (event, stage, data) => {
      authorized(event);
      if (!events.has(stage) || !data || typeof data !== 'object') return;
      const now = Date.now();
      if (now - limitStart >= 10_000) { limitStart = now; count = 0; }
      if (++count > 120) return;
      const entry = { time: new Date(now).toISOString(), event: stage };
      for (const key of flags) if (typeof data[key] === 'boolean') entry[key] = data[key];
      if (states.has(data.state)) entry.state = data.state;
      if (errors.has(data.error)) entry.error = data.error;
      if (Number.isInteger(data.reason) && data.reason >= 0 && data.reason <= 255) entry.reason = data.reason;
      if (data.source === 'window' || data.source === 'screen') entry.source = data.source;
      if (typeof data.requestedAudio === 'boolean') entry.requestedAudio = data.requestedAudio;
      for (const [key, max] of Object.entries(statsLimits)) {
        if (Number.isFinite(data[key]) && data[key] >= 0 && data[key] <= max) entry[key] = Math.round(data[key]);
      }
      if (limitations.has(data.limitation)) entry.limitation = data.limitation;
      if (codecs.has(data.codec)) entry.codec = data.codec;
      if (data.priority === 'motion' || data.priority === 'detail') entry.priority = data.priority;
      fs.mkdirSync(directory, { recursive: true });
      if ((fs.statSync(file, { throwIfNoEntry: false })?.size || 0) >= 256 * 1024) {
        fs.renameSync(file, file + '.previous');
      }
      fs.appendFileSync(file, JSON.stringify(entry) + '\n');
    });
    console.info('Screen sharing diagnostics:', file);
  }
  membershipIPC=require('./membership-ipc.cjs').registerMembershipIPC({ipcMain,authorized,client:membershipClient,links:membershipLinks,getIdleSeconds:()=>powerMonitor.getSystemIdleTime(),clipboard,send,getWindow:()=>win,Notification,onNotificationCount:updateTaskbarBadge,notificationAppearance:require('./notification-appearance.cjs').notificationAppearance({directory:path.join(app.getPath('userData'),'notification-avatars'),nativeImage,BrowserWindow}),getHost:()=>hosting?.status(),stopHost:()=>hosting.stop(),setVoiceEndpoint:(address,pin)=>address?voiceSignal.open(address,pin):voiceSignal.close()});
  ipcMain.handle('chat-text-copy', (event, text) => {
    authorized(event);
    if (typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > 12000) throw new Error('Invalid chat text');
    return clipboard.writeText(text);
  });
  require('./image-actions.cjs').registerImageActions({ ipcMain, authorized, nativeImage, clipboard, ClipboardItem: require('electron').ClipboardItem, dialog, getWindow: () => win, t });
  ipcMain.handle('window-active', event => { authorized(event); return win.isVisible() && !win.isMinimized() && win.isFocused(); });
  ipcMain.handle('autostart-get', event => {
    authorized(event);
    return process.platform === 'win32' && app.isPackaged && startup.enabled();
  });
  ipcMain.handle('autostart-set', (event, enabled) => {
    authorized(event);
    if (typeof enabled !== 'boolean' || process.platform !== 'win32' || !app.isPackaged) throw new Error(t("Автозапуск доступен в установленном приложении Windows."));
    return startup.setEnabled(enabled);
  });
  ipcMain.handle('start-in-tray-get', event => { authorized(event); return startup.inTray; });
  ipcMain.handle('start-in-tray-set', (event, value) => {
    authorized(event);
    if (typeof value !== 'boolean' || process.platform !== 'win32' || !app.isPackaged) throw new Error(t("Автозапуск доступен в установленном приложении Windows."));
    return startup.setInTray(value);
  });
  ipcMain.handle('language-get', event => { authorized(event); return language; });
  ipcMain.handle('language-set', (event, value) => {
    authorized(event);
    if (!['en', 'ru'].includes(value)) throw new Error('Invalid language');
    fs.writeFileSync(path.join(app.getPath('userData'), 'language.json'), JSON.stringify({ language: value }));
    language = value; setLanguage(value); refreshTray();
  });
  ipcMain.handle('update-state', event => { authorized(event); return { ...(updater?.state ?? { status: 'idle' }), installable: app.isPackaged }; });
  ipcMain.handle('update-rooms-set', (event, rooms) => { authorized(event); updateRooms.set(rooms); });
  ipcMain.handle('update-preference-get', event => { authorized(event); return updatePreferences.enabled; });
  ipcMain.handle('update-preference-set', (event, value) => { authorized(event); return updatePreferences.setEnabled(value); });
  ipcMain.handle('update-channel-get', event => { authorized(event); return updatePreferences.channel; });
  ipcMain.handle('update-channel-set', (event, value) => {
    authorized(event);
    if (updater?.busy) throw Error('Updater is busy');
    const channel = updatePreferences.setChannel(value);
    if (updater) { updater.channel = channel; updater.release = null; updater.set({ status: 'idle' }); }
    return channel;
  });
  ipcMain.handle('update-check', async event => { authorized(event); if (!updater) throw new Error('Updates require Windows'); return { ...await updater.check(), installable: app.isPackaged }; });
  ipcMain.handle('update-install', async event => {
    authorized(event);
    if (!updater || !app.isPackaged) throw new Error('Installing updates requires an installed Windows app');
    const state = await updater.install();
    if (state.status === 'installing') { quitting = true; app.quit(); }
    return state;
  });
  ipcMain.handle('connection-diagnose', async (event, address) => {
    authorized(event);
    try {
      const base = serverURL(address, !app.isPackaged);
      const effective = invitation(address) ? localInvitation(address, hosting.status()) : address;
      const target = serverURL(effective, !app.isPackaged);
      await verifyInvitation(effective);
      trustInvitation(effective);
      for (const endpoint of invitation(effective) ? ['/healthz', '/rtc'] : ['/healthz']) {
        const response = await safeNetFetch(`${target}${endpoint}`, { redirect: 'error', signal: AbortSignal.timeout(5000) });
        await response.body?.cancel();
        if (!response.ok) return { ok: false, message: t("{0} ответил HTTP {1}. Проверьте запуск сервера и порт в приглашении.", endpoint === '/rtc' ? t("Голосовой сервер") : t("Сервер комнаты"), response.status) };
      }
      const policyResponse = await safeNetFetch(`${target}/api/config`, { redirect: 'error', signal: AbortSignal.timeout(5000) });
      const policy = policyResponse.ok ? await policyResponse.json() : {};
      return { ok: true, e2eeRequired: policy.e2eeRequired === true, message: effective !== address
        ? t("Ваша комната доступна напрямую на этом компьютере. При подключении будет использован локальный адрес. Доступность для друга через интернет ещё не проверена.")
        : t("Сервер {0} доступен, защищённое соединение{1} проверены. Пароль и передача голоса проверяются при подключении. Это проверка из вашей текущей сети.", new URL(base).host, invitation(effective) ? t(", сертификат приглашения и голосовой сервер") : '') };
    } catch (error) { return { ok: false, message: connectionError(error) }; }
  });
  ipcMain.handle('diagnostic-command-copy', (event, address) => {
    authorized(event);
    if (typeof address !== 'string' || address.length > 14000) throw new Error(t("Неверное приглашение"));
    return clipboard.writeText(diagnosticCommand(address));
  });
  ipcMain.handle('client-performance', (event, stage, ms) => {
    authorized(event);
    membershipClient?.diagnostics?.renderer(stage, ms);
  });
  ipcMain.handle('invitation-copy', (event, address) => {
    authorized(event);
    if (typeof address !== 'string' || address.length > 14000 || !invitation(address)) throw new Error(t("Неверное приглашение"));
    return clipboard.writeText(address);
  });
  ipcMain.handle('invitation-pending', event => { authorized(event); return pendingInvitation; });
  ipcMain.handle('host-status', event => { authorized(event); return hosting.status(); });
  ipcMain.handle('host-check', (event, port) => {
    authorized(event);
    return hostResult(() => {
      if (hosting.status().running || hosting.starting || hosting.stopping) throw new HostError(t("Закройте комнату перед проверкой сети."));
      return hostCheck.start(port);
    }, t("Не удалось получить результат проверки сети. Попробуйте ещё раз."));
  });
  ipcMain.handle('host-check-cancel', event => { authorized(event); return hostResult(() => hostCheck.cancel(), t("Не удалось получить результат проверки сети. Попробуйте ещё раз.")); });
  ipcMain.handle('host-start', async (event, input) => {
    authorized(event);
    return hostResult(async () => {
      if (hostCheck.running) throw new HostError(t("Дождитесь завершения проверки сети."));
      if (membershipClient.protectedOnly && input?.protocol !== 3) throw new HostError(t('Версия API сервера не поддерживается. Обновите клиент или обратитесь к владельцу сервера.'));
      const nickname = typeof input?.nickname === 'string' && input.nickname.trim() ? input.nickname.trim() : t('Гость');
      const protectedHost = input?.protocol === 3 ? await membershipClient.prepareProtectedSelfHost(nickname, t('Компьютер')) : undefined;
      try {
        const result = await hosting.start(input, protectedHost);
        if (!protectedHost) {
          try {
            trustInvitation(result.localAddress);
            await membershipClient.join(hosting.bootstrapAddress, nickname, t('Компьютер'));
            hosting.bootstrapAddress = undefined;
          } catch (error) { await hosting.stop(); throw error; }
        }
        send('membership-changed', { serverId: result.serverId });
        return result;
      } finally {
        protectedHost?.clear();
      }
    }, t("Не удалось запустить встроенный сервер. Возможно, порт занят."));
  });
  ipcMain.handle('host-stop', async event => {
    authorized(event);
    return hostResult(async () => {
      if (hosting.starting) throw new HostError(t("Дождитесь запуска комнаты"));
      await hosting.stop();
    }, t("Не удалось закрыть комнату. Попробуйте ещё раз."));
  });
  ipcMain.handle('capabilities', async (event) => { authorized(event); return { native: !!native, platform: process.platform, packaged: app.isPackaged, secureStorage: await safeStorage.isAsyncEncryptionAvailable() }; });
  ipcMain.handle('configure-keys', (event, config) => {
    authorized(event);
    if (!config || !Number.isInteger(config.ptt) || config.ptt < 1 || config.ptt > 254) throw new Error(t("Неверная клавиша PTT"));
    for (const key of ['mute', 'deafen']) if (typeof config[key] !== 'string' || config[key].length > 64) throw new Error(t("Неверная комбинация"));
    globalShortcut.unregisterAll();
    keyConfig = config;
    native?.setPttKey(config.ptt);
    const failed = [];
    for (const action of ['mute', 'deafen']) {
      if (config[action]) {
        try { if (!globalShortcut.register(config[action], () => send('action', action))) failed.push(action); }
        catch { failed.push(action); }
      }
    }
    return { native: !!native, failed };
  });
  ipcMain.handle('duck', (event, input) => {
    authorized(event);
    if (!input || typeof input.active !== 'boolean' || !Number.isFinite(input.factor) || input.factor < 0 || input.factor > 1) throw new Error('Invalid attenuation');
    clearTimeout(duckTimer);
    native?.setDucking(input.active ? input.factor : 1);
    // Renderer refreshes this lease. Restore even if its audio loop stalls.
    if (input.active) duckTimer = setTimeout(restoreAudio, 2000);
  });
}
let developmentFriendsMessaging;
let bootstrapStarted = false;
module.exports = Object.freeze({
  // A trusted development runner can supply its already-authorized test route
  // provider before Paw starts. The packaged entry and renderer cannot enable it.
  configureDevelopmentFriendsMessaging(messaging) {
    if (app.isPackaged || bootstrapStarted || developmentFriendsMessaging ||
        (messaging?.enableOwnInvites !== true && !messaging?.requestActions && !messaging?.firstContactRequests && !messaging?.inbox && !messaging?.fileOutbox && !messaging?.interactiveHistoryLimits &&
          typeof messaging?.readFirstDeviceRosterPolicy !== 'function' && typeof messaging?.stage !== 'function')) {
      throw new Error('Development Friends messaging cannot be configured');
    }
    const { outbox, fileOutbox, requestActions, firstContactRequests, inbox, authorizeReply, interactiveOutbox, readFirstDeviceRosterPolicy } = messaging;
    const nativeSignal = firstContactRequests?.nativeSignal;
    const ordinaryPreKeys = nativeSignal?.ordinaryPreKeys;
    const ownDeviceSync = nativeSignal?.ownDeviceSync;
    const ownSharedPins = ownDeviceSync?.sharedPins;
    const ownPresence = ownDeviceSync?.presence;
    const knownOwnPresence = ownPresence != null && Number.isSafeInteger(ownPresence.requestTTL) &&
      ownPresence.requestTTL > 0 && ownPresence.requestTTL <= ownDeviceSync.packetTTL &&
      (ownPresence.assignmentTTL === undefined ? typeof ownPresence.readPublisherProof === 'function'
        : ownPresence.readPublisherProof === undefined && Number.isSafeInteger(ownPresence.assignmentTTL) && ownPresence.assignmentTTL > 0);
    const privateActivity = ownPresence?.activityReports;
    const knownPrivateActivity = privateActivity !== undefined && knownOwnPresence &&
      privateActivity && typeof privateActivity === 'object' && Reflect.ownKeys(privateActivity).length === 3 &&
      ['maxAgeMs', 'maxActivityAgeMs', 'maxFutureSkewMs'].every(key => Object.hasOwn(privateActivity, key)) &&
      Number.isSafeInteger(privateActivity.maxAgeMs) && privateActivity.maxAgeMs > 0 &&
      privateActivity.maxAgeMs <= Math.min(ownDeviceSync.packetTTL, contactPresenceMaxAgeMs) &&
      Number.isSafeInteger(privateActivity.maxActivityAgeMs) && privateActivity.maxActivityAgeMs > 0 &&
      Number.isSafeInteger(privateActivity.maxFutureSkewMs) && privateActivity.maxFutureSkewMs >= 0 &&
      privateActivity.maxFutureSkewMs <= privateActivity.maxAgeMs;
    if (privateActivity !== undefined && !knownPrivateActivity) {
      throw new Error('Development Friends private activity cannot be configured');
    }
    if (ownPresence !== undefined && !knownOwnPresence) {
      throw new Error('Development Friends presence publisher cannot be configured');
    }
    const directTextTTL = nativeSignal?.directTextTTL;
    const requireCompleteTextRoster = nativeSignal?.requireCompleteTextRoster;
    const attachments = nativeSignal?.attachments;
    const interactive = nativeSignal?.interactive;
    const textMutations = nativeSignal?.textMutations;
    const sharedPins = nativeSignal?.sharedPins;
    const sharedCommunity = nativeSignal?.sharedCommunity;
    const profileExchange = nativeSignal?.profileExchange;
    const routeDisclosure = nativeSignal?.routeDisclosure;
    const standbyText = nativeSignal?.standbyText;
    if (nativeSignal?.enablePeerClosureControl !== undefined &&
        (nativeSignal.enablePeerClosureControl !== true || requireCompleteTextRoster !== true ||
          directTextTTL === undefined || inbox !== undefined)) {
      throw new Error('Development Friends peer closure control cannot be configured');
    }
    if (nativeSignal?.autoStandbyTextQualification !== undefined &&
        (nativeSignal.autoStandbyTextQualification !== true || requireCompleteTextRoster !== true ||
          !standbyText || !routeDisclosure?.candidateConsent || inbox !== undefined)) {
      throw new Error('Development Friends automatic standby qualification cannot be configured');
    }
    if (standbyText !== undefined && (!routeDisclosure?.candidateConsent || inbox !== undefined ||
        typeof standbyText?.supportsPeer !== 'function')) {
      throw new Error('Development Friends standby text cannot be configured');
    }
    if (routeDisclosure !== undefined && (!directTextTTL || inbox !== undefined ||
        typeof routeDisclosure?.supportsPeer !== 'function' || typeof routeDisclosure.mayDisclose !== 'function' ||
        !Number.isSafeInteger(routeDisclosure.ttlMs) || routeDisclosure.ttlMs <= 0 ||
        (routeDisclosure.candidateConsent !== undefined && (typeof routeDisclosure.candidateConsent?.supportsPeer !== 'function' ||
          !Number.isSafeInteger(routeDisclosure.candidateConsent.ttlMs) || routeDisclosure.candidateConsent.ttlMs <= 0 ||
          routeDisclosure.candidateConsent.ttlMs > routeDisclosure.ttlMs)))) {
      throw new Error('Development Friends Relay proposal cannot be configured');
    }
    let nativeInteractive;
    if (textMutations !== undefined && (requireCompleteTextRoster !== true || inbox !== undefined ||
        typeof textMutations?.supportsPeer !== 'function')) {
      throw new Error('Development Friends text mutation transport cannot be configured');
    }
    if (sharedPins !== undefined && (directTextTTL === undefined || requireCompleteTextRoster !== true || inbox !== undefined ||
        typeof sharedPins?.supportsPeer !== 'function')) {
      throw new Error('Development Friends shared pin transport cannot be configured');
    }
    if (sharedCommunity !== undefined && (directTextTTL === undefined || requireCompleteTextRoster !== true ||
        inbox !== undefined || typeof sharedCommunity?.supportsPeer !== 'function')) {
      throw new Error('Development Friends shared Community transport cannot be configured');
    }
    if (ownSharedPins !== undefined && (!sharedPins || typeof ownSharedPins?.readApproved !== 'function' ||
        (ownSharedPins.onResult !== undefined && typeof ownSharedPins.onResult !== 'function'))) {
      throw new Error('Development Friends own-device shared pin operation cannot be configured');
    }
    if (interactive !== undefined) {
      const { ttl, pageLimit, limits, supportsPeer } = interactive ?? {};
      const { maxPayloadBytes, maxEnvelopeRecords, maxAdmissionBytes, maxPendingEnvelopes, journal } = limits ?? {};
      if (directTextTTL === undefined || inbox !== undefined || interactiveOutbox !== undefined || messaging.interactiveHistoryLimits !== undefined ||
          typeof supportsPeer !== 'function' || ![ttl, pageLimit, maxPayloadBytes, maxEnvelopeRecords, maxAdmissionBytes, maxPendingEnvelopes]
            .every(value => Number.isSafeInteger(value) && value > 0) || pageLimit > maxPendingEnvelopes ||
          maxPayloadBytes > 64 * 1024 || maxAdmissionBytes > 1024 * 1024 || maxPendingEnvelopes > Math.floor((1024 * 1024 - 64) / 195)) {
        throw new Error('Development Friends interactive transport cannot be configured');
      }
      nativeInteractive = Object.freeze({ ttl, pageLimit, supportsPeer: supportsPeer.bind(interactive), limits: Object.freeze({
        maxPayloadBytes, maxEnvelopeRecords, maxAdmissionBytes, maxPendingEnvelopes,
        journal: Object.freeze(validateFriendsInteractiveJournalLimits(journal)),
      }) });
    }
    let nativeProfileExchange;
    if (profileExchange !== undefined) {
      const { supportsPeer, ttlMs, pageLimit, maxPendingEnvelopes, maxPayloadBytes, contactPresence } = profileExchange ?? {};
      if (requireCompleteTextRoster !== true || inbox !== undefined || typeof supportsPeer !== 'function' ||
          ![ttlMs, pageLimit, maxPendingEnvelopes, maxPayloadBytes].every(value => Number.isSafeInteger(value) && value > 0) ||
          ttlMs > 30 * 24 * 60 * 60 * 1000 || pageLimit > maxPendingEnvelopes || maxPendingEnvelopes > 256 ||
          maxPayloadBytes > dmProfilePayloadCeiling) {
        throw new Error('Development Friends profile exchange cannot be configured');
      }
      let contact;
      if (contactPresence !== undefined) {
        const { supportsPeer, ttlMs, pageLimit, maxPendingEnvelopes } = contactPresence ?? {};
        if (!knownOwnPresence || typeof supportsPeer !== 'function' ||
            ![ttlMs, pageLimit, maxPendingEnvelopes].every(value => Number.isSafeInteger(value) && value > 0) ||
            ttlMs > contactPresenceMaxAgeMs || pageLimit > maxPendingEnvelopes || maxPendingEnvelopes > 128) {
          throw new Error('Development Friends contact presence cannot be configured');
        }
        contact = Object.freeze({ supportsPeer: supportsPeer.bind(contactPresence), ttlMs, pageLimit, maxPendingEnvelopes });
      }
      nativeProfileExchange = Object.freeze({ supportsPeer: supportsPeer.bind(profileExchange),
        ttlMs, pageLimit, maxPendingEnvelopes, maxPayloadBytes,
        ...(contact && { contactPresence: contact }) });
    }
    const openFirstContactWorker = firstContactRequests?.openWorker;
    const openFirstContactReceiver = firstContactRequests?.openReceiver;
    const validNativeSignal = nativeSignal && typeof nativeSignal.api?.PrivateKey?.deserialize === 'function' &&
      typeof nativeSignal.api.PrivateKey.generate === 'function' &&
      typeof nativeSignal.api.signalEncrypt === 'function' && typeof nativeSignal.api.signalDecryptPreKey === 'function' &&
      ['community-members', 'codes-only'].includes(nativeSignal.policy) &&
      Number.isSafeInteger(nativeSignal.maximumRequests) && nativeSignal.maximumRequests > 0 &&
      (nativeSignal.verifyPending === undefined || typeof nativeSignal.verifyPending === 'function') &&
      (nativeSignal.authorizePending === undefined || typeof nativeSignal.authorizePending === 'function') &&
      (nativeSignal.openTLS === undefined || typeof nativeSignal.openTLS === 'function') &&
      (directTextTTL === undefined || (Number.isSafeInteger(directTextTTL) && directTextTTL > 0)) &&
      (requireCompleteTextRoster === undefined || (typeof requireCompleteTextRoster === 'boolean' && directTextTTL !== undefined)) &&
      (attachments === undefined || (directTextTTL !== undefined && Number.isSafeInteger(attachments?.fileTTL) &&
        attachments.fileTTL > 0 && typeof attachments.supportsPeer === 'function' &&
        (attachments.acceptRecoveryRequests === undefined || typeof attachments.acceptRecoveryRequests === 'boolean') &&
        (attachments.relayGalleryCapability === undefined || typeof attachments.relayGalleryCapability === 'boolean') &&
        (attachments.previewQualification === undefined || typeof attachments.previewQualification === 'boolean') &&
        (attachments.readGalleryCapability === undefined || typeof attachments.readGalleryCapability === 'function') &&
        (attachments.supportsRecoveryPeer === undefined || typeof attachments.supportsRecoveryPeer === 'function'))) &&
      (ordinaryPreKeys === undefined || (Number.isSafeInteger(ordinaryPreKeys?.lifetimeMs) && ordinaryPreKeys.lifetimeMs > 0 &&
        Number.isSafeInteger(ordinaryPreKeys.pairsPerRelay) && ordinaryPreKeys.pairsPerRelay > 0 && ordinaryPreKeys.pairsPerRelay <= 16)) &&
      (ownDeviceSync === undefined || (Number.isSafeInteger(ownDeviceSync?.packetTTL) && ownDeviceSync.packetTTL > 0 &&
        Number.isSafeInteger(ownDeviceSync.preKeyTTL) && ownDeviceSync.preKeyTTL > 0));
    if (firstContactRequests !== undefined &&
        (nativeSignal === undefined ? typeof openFirstContactWorker !== 'function' : !validNativeSignal || openFirstContactWorker !== undefined)) {
      throw new Error('Development Friends first-contact requests cannot be configured');
    }
    if (openFirstContactReceiver !== undefined && (nativeSignal !== undefined || typeof openFirstContactReceiver !== 'function')) {
      throw new Error('Development Friends first-contact receiver cannot be configured');
    }
    if (firstContactRequests?.resolveAdmission !== undefined && typeof firstContactRequests.resolveAdmission !== 'function') {
      throw new Error('Development Friends first-contact requests cannot be configured');
    }
    if (readFirstDeviceRosterPolicy !== undefined && typeof readFirstDeviceRosterPolicy !== 'function') {
      throw new Error('Development Friends first-device policy cannot be configured');
    }
    const interactiveHistoryLimits = messaging.interactiveHistoryLimits === undefined ? undefined
      : Object.freeze(validateFriendsInteractiveJournalLimits(messaging.interactiveHistoryLimits));
    if (interactiveOutbox !== undefined && (!interactiveHistoryLimits ||
        ['getDeviceId', 'openOutbox', 'resolveRoute'].some(method => typeof interactiveOutbox?.[method] !== 'function') ||
        (interactiveOutbox.resolveActionTargets !== undefined && typeof interactiveOutbox.resolveActionTargets !== 'function') ||
        !Number.isSafeInteger(interactiveOutbox.pageLimit) || interactiveOutbox.pageLimit <= 0)) {
      throw new Error('Development Friends interactive outbox cannot be configured');
    }
    if (authorizeReply !== undefined && (typeof messaging.stage !== 'function' || typeof authorizeReply !== 'function')) {
      throw new Error('Development Friends reply authorization cannot be configured');
    }
    if (inbox !== undefined && ['getDeviceId', 'subscribeRoutes', 'resolvePeer'].some(method => typeof inbox?.[method] !== 'function')) {
      throw new Error('Development Friends inbox cannot be configured');
    }
    if (requestActions !== undefined &&
        (typeof requestActions?.resolveRequest !== 'function' || typeof requestActions.submitResolution !== 'function' ||
          typeof requestActions.listPendingResolutions !== 'function' ||
          ((requestActions.listIncomingResolutions !== undefined || requestActions.receiveResolution !== undefined) &&
            (typeof requestActions.listIncomingResolutions !== 'function' || typeof requestActions.receiveResolution !== 'function')))) {
      throw new Error('Development Friends request actions cannot be configured');
    }
    if (outbox !== undefined &&
        (typeof outbox?.getDeviceId !== 'function' || typeof outbox.resolveRoute !== 'function')) {
      throw new Error('Development Friends outbox cannot be configured');
    }
    if (fileOutbox !== undefined &&
        (typeof fileOutbox?.authorizeLocal !== 'function' ||
          ((fileOutbox.getDeviceId !== undefined || fileOutbox.resolveTargets !== undefined) &&
            (typeof fileOutbox.getDeviceId !== 'function' || typeof fileOutbox.resolveTargets !== 'function')))) {
      throw new Error('Development Friends file outbox cannot be configured');
    }
    developmentFriendsMessaging = Object.freeze({
      enableOwnInvites: messaging.enableOwnInvites === true,
      ...(typeof messaging.stage === 'function' && { stage: messaging.stage.bind(messaging) }),
      ...(readFirstDeviceRosterPolicy && { readFirstDeviceRosterPolicy: readFirstDeviceRosterPolicy.bind(messaging) }),
      ...(authorizeReply && { authorizeReply: authorizeReply.bind(messaging) }),
      ...(requestActions && { requestActions: Object.freeze({
        resolveRequest: requestActions.resolveRequest.bind(requestActions),
        submitResolution: requestActions.submitResolution.bind(requestActions),
        listPendingResolutions: requestActions.listPendingResolutions.bind(requestActions),
        listIncomingResolutions: requestActions.listIncomingResolutions?.bind(requestActions),
        receiveResolution: requestActions.receiveResolution?.bind(requestActions),
      }) }),
      ...(firstContactRequests && { firstContactRequests: Object.freeze({ resolveAdmission: firstContactRequests.resolveAdmission?.bind(firstContactRequests),
        ...(nativeSignal ? { nativeSignal: Object.freeze({ api: nativeSignal.api, policy: nativeSignal.policy,
          maximumRequests: nativeSignal.maximumRequests, directTextTTL, requireCompleteTextRoster,
          ...(nativeSignal.openTLS && { openTLS: nativeSignal.openTLS }),
          verifyPending: nativeSignal.verifyPending?.bind(nativeSignal),
          authorizePending: nativeSignal.authorizePending?.bind(nativeSignal),
          interactive: nativeInteractive,
          textMutations: textMutations && Object.freeze({ supportsPeer: textMutations.supportsPeer.bind(textMutations) }),
          sharedPins: sharedPins && Object.freeze({ supportsPeer: sharedPins.supportsPeer.bind(sharedPins) }),
          sharedCommunity: sharedCommunity && Object.freeze({ supportsPeer: sharedCommunity.supportsPeer.bind(sharedCommunity) }),
          profileExchange: nativeProfileExchange,
          standbyText: standbyText && Object.freeze({ supportsPeer: standbyText.supportsPeer.bind(standbyText) }),
          ...(nativeSignal.autoStandbyTextQualification === true && { autoStandbyTextQualification: true }),
          ...(nativeSignal.enablePeerClosureControl === true && { enablePeerClosureControl: true }),
          routeDisclosure: routeDisclosure && Object.freeze({ ttlMs: routeDisclosure.ttlMs,
            supportsPeer: routeDisclosure.supportsPeer.bind(routeDisclosure), mayDisclose: routeDisclosure.mayDisclose.bind(routeDisclosure),
            ...(routeDisclosure.candidateConsent && { candidateConsent: Object.freeze({ ttlMs: routeDisclosure.candidateConsent.ttlMs,
              supportsPeer: routeDisclosure.candidateConsent.supportsPeer.bind(routeDisclosure.candidateConsent) }) }) }),
          attachments: attachments && Object.freeze({ fileTTL: attachments.fileTTL,
            supportsPeer: attachments.supportsPeer.bind(attachments), acceptRecoveryRequests: attachments.acceptRecoveryRequests === true,
            ...(attachments.relayGalleryCapability === true && { relayGalleryCapability: true }),
            ...(attachments.previewQualification === true && { previewQualification: true }),
            ...(attachments.readGalleryCapability && { readGalleryCapability: attachments.readGalleryCapability.bind(attachments) }),
            ...(attachments.supportsRecoveryPeer && { supportsRecoveryPeer: attachments.supportsRecoveryPeer.bind(attachments) }) }),
          ordinaryPreKeys: ordinaryPreKeys && Object.freeze({ lifetimeMs: ordinaryPreKeys.lifetimeMs, pairsPerRelay: ordinaryPreKeys.pairsPerRelay }),
          ownDeviceSync: ownDeviceSync && Object.freeze({ packetTTL: ownDeviceSync.packetTTL, preKeyTTL: ownDeviceSync.preKeyTTL,
            ...(ownDeviceSync.persistentContentTransport === true && { persistentContentTransport: true }),
            ...(knownOwnPresence && { presence: Object.freeze({ requestTTL: ownPresence.requestTTL,
              ...(knownPrivateActivity && { activityReports: Object.freeze({ ...privateActivity }) }),
              ...(ownPresence.assignmentTTL === undefined ? { readPublisherProof: ownPresence.readPublisherProof.bind(ownPresence) }
                : { assignmentTTL: ownPresence.assignmentTTL }) }) }),
            ...(ownSharedPins && { sharedPins: Object.freeze({ readApproved: ownSharedPins.readApproved.bind(ownSharedPins),
              onResult: ownSharedPins.onResult?.bind(ownSharedPins) }) }) }) }) }
          : { openWorker: openFirstContactWorker.bind(firstContactRequests),
            openReceiver: openFirstContactReceiver?.bind(firstContactRequests) }) }) }),
      ...(inbox && { inbox: Object.freeze({ getDeviceId: inbox.getDeviceId.bind(inbox),
        subscribeRoutes: inbox.subscribeRoutes.bind(inbox), resolvePeer: inbox.resolvePeer.bind(inbox) }) }),
      ...(outbox && { outbox: Object.freeze({
        getDeviceId: outbox.getDeviceId.bind(outbox), resolveRoute: outbox.resolveRoute.bind(outbox),
      }) }),
      ...(interactiveHistoryLimits && { interactiveHistoryLimits }),
      ...(interactiveOutbox && { interactiveOutbox: Object.freeze({
        getDeviceId: interactiveOutbox.getDeviceId.bind(interactiveOutbox), openOutbox: interactiveOutbox.openOutbox.bind(interactiveOutbox),
        resolveRoute: interactiveOutbox.resolveRoute.bind(interactiveOutbox), pageLimit: interactiveOutbox.pageLimit,
        ...(interactiveOutbox.resolveActionTargets && {
          resolveActionTargets: interactiveOutbox.resolveActionTargets.bind(interactiveOutbox),
        }),
      }) }),
      ...(fileOutbox && { fileOutbox: Object.freeze({ authorizeLocal: fileOutbox.authorizeLocal.bind(fileOutbox),
        ...(fileOutbox.resolveTargets && { getDeviceId: fileOutbox.getDeviceId.bind(fileOutbox),
          resolveTargets: fileOutbox.resolveTargets.bind(fileOutbox) }),
      }) }),
    });
  },
});

if (!app.requestSingleInstanceLock()) app.quit();
else {
  app.on('second-instance', (_event, args) => { acceptInvitation(args); win?.restore(); win?.show(); win?.focus(); });
  app.on('open-url', (event, address) => { event.preventDefault(); acceptInvitation([address]); win?.show(); win?.focus(); });
  app.whenReady().then(async () => {
    bootstrapStarted = true;
    if (app.isPackaged && !process.argv.includes('--smoke')) app.setAsDefaultProtocolClient('pawtalk');
    for (const location of [path.join(app.getPath('userData'), 'language.json'), path.join(path.dirname(app.getPath('exe')), 'language.json')]) {
      try { const saved = JSON.parse(fs.readFileSync(location, 'utf8')); if (['en', 'ru'].includes(saved.language)) { language = saved.language; break; } } catch {}
    }
    fs.mkdirSync(app.getPath('userData'), { recursive: true });
    startup = new StartupSettings(app, path.join(app.getPath('userData'), 'startup.json'));
    updatePreferences = new UpdatePreferences(path.join(app.getPath('userData'), 'update-settings.json'));
    updateRooms = new UpdateRooms(path.join(app.getPath('userData'), 'update-rooms.json'), {
      effective: address => localInvitation(address, hosting?.status()), verify: verifyInvitation, trust: trustInvitation });
    fs.writeFileSync(path.join(app.getPath('userData'), 'language.json'), JSON.stringify({ language }));
    setLanguage(language);
    if (process.platform === 'win32') updater = new Updater({ current: app.getVersion(),
      channel: updatePreferences.channel,
      directory: path.join(app.getPath('userData'), 'updates'), script: app.isPackaged ? path.join(process.resourcesPath, 'updates/install-update.ps1') : path.join(__dirname, '../scripts/install-update.ps1'),
      installDirectory: path.dirname(app.getPath('exe')), executable: app.getPath('exe'), language: () => language,
      rooms: () => updateRooms.sources(), roomFetcher: (...args) => safeNetFetch(...args),
      onState: state => send('update-changed', { ...state, installable: app.isPackaged }) });
    acceptInvitation(process.argv);
    hosting = new SelfHost(app.isPackaged ? path.join(process.resourcesPath, 'server') : path.join(__dirname, '../../../../resources/server'), value => {
      if(value.running)hostedServerId=value.serverId;
      else if(hostedServerId){const ended=hostedServerId;hostedServerId=undefined;void membershipIPC?.serverEnded(ended).catch(()=>{});}
      send('host-changed', value);
    });
    session.defaultSession.setCertificateVerifyProc((request, callback) => {
      // The callback exposes no port. Force the renderer's URL-aware error
      // handler to decide pinned origins; main-process requests use isolated pools.
      const pinned=[...certificatePins.keys()].some(origin=>new URL(origin).hostname.replace(/^\[|\]$/g,'')===request.hostname.replace(/^\[|\]$/g,''));
      callback(pinned?-2:-3);
    });
    app.on('certificate-error', (event, _contents, url, _error, certificate, callback) => {
      const pin = knownPin(url);
      if (_contents===win?.webContents && pin && certificateFingerprint(certificate) === pin) { event.preventDefault(); callback(true); }
      else callback(false);
    });
    // Friends secret protection is independent of the DM messaging profile.
    // A package can carry the qualified addon while DM remains disabled; new
    // Friends roots must still use it, and legacy containers remain readable.
    loadFriendsDPAPI();
    credentials = new CredentialStore(path.join(app.getPath('userData'), 'credentials'), {
      isEncryptionAvailable: () => safeStorage.isAsyncEncryptionAvailable(),
      encryptString: value => safeStorage.encryptStringAsync(value),
      decryptString: async value => (await safeStorage.decryptStringAsync(value)).result,
    }, { encryptionFor(origin, existing) {
      if (typeof origin !== 'string') return null;
      const friendsSecret = origin.startsWith('pawtalk:friends:');
      const pawMarker = /^pawtalk:paw-lock-registered:v1:[0-9a-f]{64}$/.test(origin);
      if (!friendsSecret && !pawMarker) return null;
      if (existing !== undefined && friendsContainerKind(existing) === 'legacy') return null;
      // Old profiles and Clients without the Friends addon keep their legacy
      // marker. New profiles use the same direct user-bound DPAPI as the root.
      if (pawMarker && !friendsDPAPI) return null;
      const selected = friendsProtection(`credential:${origin}`);
      return { isEncryptionAvailable: () => selected.isAsyncEncryptionAvailable(),
        encryptString: value => selected.encryptStringAsync(value),
        decryptString: async value => (await selected.decryptStringAsync(value)).result };
    } });
    membershipClient=new MembershipClient({credentials,fetcher:memberFetch,verify:address=>serverCertificate(address),trust:address=>trustInvitation(address),allowLoopback:!app.isPackaged,
      // diagnostics: clientPerformance(path.join(app.getPath('userData'), 'diagnostics')),
      protectedOnly: process.env.PAWTALK_REVIEW_API3_ONLY === 'true'});
    membershipLinks=new MembershipLinks(membershipClient);
    session.defaultSession.setPermissionRequestHandler((contents, permission, callback, details) => {
      callback(contents === win?.webContents && (permission === 'fullscreen' ||
        permission === 'display-capture' && details.isMainFrame === true ||
        permission === 'media' && details.mediaTypes?.every(type => type === 'audio')));
    });
    session.defaultSession.setPermissionCheckHandler((contents, permission, _origin, details) => contents === win?.webContents &&
      (permission === 'fullscreen' || permission === 'display-capture' && details.isMainFrame === true ||
        permission === 'media' && details.mediaType === 'audio'));
    const windowIcon = nativeImage.createFromPath(path.join(__dirname, '../assets/pawtalk.png'));
    // Installed Friends QA must exercise the same foreground gate as a user.
    // Keep the ordinary smoke's no-protocol-registration behavior.
    const visibleFriendsSmoke = app.isPackaged && process.platform === 'win32' &&
      process.argv.includes('--smoke') && process.argv.includes('--friends-stock-qa-visible') &&
      process.env.GITHUB_ACTIONS === 'true' && process.env.CI === 'true' &&
      process.env.PAWTALK_FRIENDS_STOCK_QA === 'qualified-native-candidate';
    const showOnLaunch = (!process.argv.includes('--smoke') || visibleFriendsSmoke) &&
      !(process.argv.includes('--start-in-tray') && !pendingInvitation);
    win = new BrowserWindow({ show: false, width: 1240, height: 820, minWidth: 940, minHeight: 650, backgroundColor: '#191b22', title: 'PawTalk', icon: windowIcon,
      webPreferences: { preload: path.join(__dirname, 'preload.cjs'), contextIsolation: true, sandbox: true, nodeIntegration: false,
        backgroundThrottling: false, offscreen: process.argv.includes('--offscreen-smoke'),
        additionalArguments: screenDiagnostics ? ['--pawtalk-screen-diagnostics'] : [] },
    });
    win.removeMenu();
    if (process.platform === 'win32') {
      const executable = app.getPath('exe');
      win.setAppDetails(app.isPackaged ? windowIdentity(executable) : windowIdentity(executable,
        path.join(__dirname, '../assets/pawtalk.ico'), path.resolve(process.argv[1] ?? app.getAppPath())));
      win.on('show', () => updateTaskbarBadge());
      win.on('restore', () => updateTaskbarBadge());
    }
    for (const event of ['show', 'hide', 'minimize', 'restore', 'focus', 'blur']) win.on(event, () => send('window-active-changed', win.isVisible() && !win.isMinimized() && win.isFocused()));
    win.webContents.setWindowOpenHandler(externalLinkHandler(url => shell.openExternal(url)));
    win.webContents.on('will-navigate', event => event.preventDefault());
    win.webContents.on('render-process-gone', restoreAudio);
    win.on('close', event => { if (!quitting) { event.preventDefault(); win.hide(); } });
    const appDocument = path.join(__dirname, '../dist/index.html');
    friendsStartup = beginFriendsBesideCommunity({ ipcMain, registerCommunity: registerIPC,
      construct: async friendsStage => {
        const friendsIdentity = new FriendsIdentity(credentials);
        const pawSettings = createPawLockSettings({ directory: path.join(app.getPath('userData'), 'paw-lock') });
        const pawMigration = createPawLockProfileMigration({ identity: friendsIdentity, settings: pawSettings, credentials });
        const messaging = await selectFriendsMessaging({ packaged: app.isPackaged, platform: process.platform,
          appPath: app.getAppPath(), resourcesPath: process.resourcesPath, loadDPAPI: loadFriendsDPAPI,
          development: developmentFriendsMessaging,
          fallback: () => ({ acceptedConsent: createFriendsNativeConsentProvider({ credentials, friendsIdentity }) }) });
        friendsStage.assertPreparing();
        return configureFriendsHistory(friendsIdentity,
          devURL ? new URL(devURL).href : pathToFileURL(appDocument).href,
          messaging, pawMigration, pawSettings, friendsStage);
      }, activate: candidate => candidate.activateFriends() });
    void friendsStartup.ready.then(history => {
      if (quitting) return;
      friendsHistory = history;
      if (!history) console.error('Friends startup is unavailable');
    });
    if (showOnLaunch) win.show();
    membershipIPC.start();
    if (native) {
      try { native.startPtt(down => send('ptt', down)); }
      catch { native = undefined; console.error('Windows input hooks are unavailable'); }
    }
    const icon = nativeImage.createFromPath(path.join(__dirname, '../assets/tray.ico'));
    if (icon.isEmpty()) throw new Error('PawTalk tray icon is missing');
    tray = new Tray(icon);
    tray.setToolTip('PawTalk');
    refreshTray();
    tray.on('double-click', () => win.show());
    powerMonitor.on('suspend', () => { restoreAudio(); membershipIPC?.suspend();send('suspend', true); void hostCheck.cancel(); if (hosting.starting) hosting.cancelled = true; else void hosting.stop(t("Комната закрыта: компьютер перешёл в сон")); });
    powerMonitor.on('lock-screen', () => { restoreAudio(); send('ptt', false); });
    if (devURL) await win.loadURL(devURL); else await win.loadFile(appDocument);
    // The hosted installed QA runner may focus the Chromium page without
    // activating its native window. Only its explicit visible smoke can
    // request foreground; protected Friends IPC still verifies isFocused().
    if (visibleFriendsSmoke) {
      win.focus();
      console.error(`FRIENDS_STOCK_QA_NATIVE_WINDOW visible=${win.isVisible()} focused=${win.isFocused()}`);
    }
    await confirmUpdateStarted(path.join(app.getPath('userData'), 'updates'), app.getVersion(), app.getPath('exe'));
    if (updatePreferences.enabled && app.isPackaged) void updater?.check();
  });
  let quitCleanupStarted = false;
  let quitCleanupFinished = false;
  app.on('before-quit', event => {
    if (quitCleanupFinished) return;
    event.preventDefault();
    if (quitCleanupStarted) return;
    quitCleanupStarted = true;
    quitting = true;
    for (const cleanup of [() => membershipIPC?.stop(), restoreAudio, () => native?.shutdown(),
      () => globalShortcut.unregisterAll()]) {
      try { cleanup(); } catch { console.error('PawTalk shutdown cleanup failed'); }
    }
    void runBoundedQuitCleanup([
      () => friendsStartup?.abort() ?? friendsHistory?.close(),
      async () => {
        if (!hosting) return;
        try {
          await hostCheck.cancel();
          while (hosting.starting) await new Promise(resolve => setTimeout(resolve, 100));
          await hosting.stop();
        } finally { await membershipClient?.diagnostics?.close(); }
      },
    ], 15_000).then(result => {
      if (result === 'timed-out') console.error('PawTalk shutdown cleanup timed out');
      quitCleanupFinished = true;
      app.quit();
    });
  });
  app.on('window-all-closed', () => { if (quitting) app.quit(); });
}
