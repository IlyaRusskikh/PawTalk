const { contextBridge, ipcRenderer } = require('electron');
// The native live lane is not yet qualified on the installed Client/Relay.
const friendsTypingAvailable = false;
async function invokeHost(channel, ...args) {
  const result = await ipcRenderer.invoke(channel, ...args);
  if (result.error) throw new Error(result.error);
  return result.value;
}
function listen(channel, callback) {
  const listener = (_event, value) => callback(value);
  ipcRenderer.on(channel, listener);
  return () => ipcRenderer.removeListener(channel, listener);
}
contextBridge.exposeInMainWorld('desktop', {
  friendsTypingAvailable,
  ...(friendsTypingAvailable && {
    openFriendsTypingWindow: scope => ipcRenderer.invoke('friends-typing-window-open', scope),
    requestFriendsTypingWindow: (sessionId, nonempty) => ipcRenderer.invoke('friends-typing-window-request', sessionId, nonempty),
    publishFriendsTypingWindow: sessionId => ipcRenderer.invoke('friends-typing-window-publish', sessionId),
    closeFriendsTypingWindow: sessionId => ipcRenderer.invoke('friends-typing-window-close', sessionId),
    onFriendsTypingWindowEvent: callback => listen('friends-typing-window-event', callback),
  }),
  membership: (action,input) => ipcRenderer.invoke('membership',action,input),
  getFriendsIdentity: () => ipcRenderer.invoke('friends-identity-get'),
  friendsIdentityRecovery: (...input) => ipcRenderer.invoke('friends-identity-recovery', ...input),
  getFriendsProfileDetails: profileId => ipcRenderer.invoke('friends-profile-details-get', profileId),
  setFriendsProfileDetails: (profileId, details) => ipcRenderer.invoke('friends-profile-details-set', profileId, details),
  getFriendsPeerProfile: peerId => ipcRenderer.invoke('friends-peer-profile-get', peerId),
  shareFriendsProfile: peerId => ipcRenderer.invoke('friends-peer-profile-share', peerId),
  getFriendsProfilePublication: peerId => ipcRenderer.invoke('friends-peer-profile-publication', peerId),
  copyFriendsProfileId: profileId => ipcRenderer.invoke('friends-profile-id-copy', profileId),
  getFriendsRelationship: peerId => ipcRenderer.invoke('friends-relationship-get', { peerId }),
  changeFriendsRelationship: (peerId, action, token) => ipcRenderer.invoke('friends-relationship-change', { peerId, action, token }),
  listFriendsBlocked: (cursor = null, _hiddenOnly, query) => ipcRenderer.invoke('friends-blocked-list',
    { cursor, ...(query === undefined ? {} : { query }) }),
  createFriendsIdentity: () => ipcRenderer.invoke('friends-identity-create'),
  friendsFirstDeviceSetupPreview: profileId => ipcRenderer.invoke('friends-first-device-setup-preview', profileId),
  friendsFirstDeviceSetupApply: token => ipcRenderer.invoke('friends-first-device-setup-apply', token),
  listFriendsOwnDevices: profileId => ipcRenderer.invoke('friends-device-roster-list', profileId),
  friendsPresenceAssignmentAvailable: profileId => ipcRenderer.invoke('friends-presence-assignment-available', profileId),
  assignFriendsPresencePublisher: (profileId, targetDeviceId, rosterHead) =>
    ipcRenderer.invoke('friends-presence-assignment-set', profileId, targetDeviceId, rosterHead),
  friendsOwnPresenceReviewAvailable: profileId => ipcRenderer.invoke('friends-own-presence-available', profileId),
  previewFriendsOwnPresenceRequest: (profileId, requesterId, rosterHead) =>
    ipcRenderer.invoke('friends-own-presence-review', profileId, requesterId, rosterHead),
  confirmFriendsOwnPresenceRequest: token => ipcRenderer.invoke('friends-own-presence-confirm', token),
  cancelFriendsOwnPresenceRequest: token => ipcRenderer.invoke('friends-own-presence-cancel', token),
  listFriendsOwnDeviceRelays: (profileId, peerDeviceId, rosterHead, cursor) =>
    ipcRenderer.invoke('friends-own-device-relay-list', profileId, peerDeviceId, rosterHead, cursor),
  applyFriendsOwnDeviceRelay: token => ipcRenderer.invoke('friends-own-device-relay-apply', token),
  signPersistentOwnDeviceTransportVote: (profileId, peerDeviceId, rosterHead, reviewText) =>
    ipcRenderer.invoke('friends-persistent-own-device-transport-vote', profileId, peerDeviceId, rosterHead, reviewText),
  signPersistentOwnDeviceContentVote: (profileId, peerDeviceId, rosterHead, peerId, category, reviewText) =>
    ipcRenderer.invoke('friends-persistent-own-device-content-vote', profileId, peerDeviceId, rosterHead,
      peerId, category, reviewText),
  checkPersistentOwnPreviewConsent: (profileId, peerDeviceId, rosterHead, peerId) =>
    ipcRenderer.invoke('friends-persistent-own-preview-consent', profileId, peerDeviceId, rosterHead, peerId),
  queuePersistentOwnPreviewTransfer: (profileId, peerDeviceId, rosterHead, peerId, approvalDigest, role, messageId = null) =>
    ipcRenderer.invoke('friends-persistent-own-preview-queue', profileId, peerDeviceId, rosterHead,
      peerId, approvalDigest, role, messageId),
  checkPersistentOwnTextConsent: (profileId, peerDeviceId, rosterHead, peerId) =>
    ipcRenderer.invoke('friends-persistent-own-text-consent', profileId, peerDeviceId, rosterHead, peerId),
  queuePersistentOwnTextTransfer: (profileId, peerDeviceId, rosterHead, peerId, approvalDigest, role) =>
    ipcRenderer.invoke('friends-persistent-own-text-queue', profileId, peerDeviceId, rosterHead,
      peerId, approvalDigest, role),
  renameFriendsOwnDevice: (profileId, deviceId, rosterHead, name) => ipcRenderer.invoke('friends-device-roster-rename', profileId, deviceId, rosterHead, name),
  revokeFriendsOwnDevice: (profileId, deviceId, rosterHead) => ipcRenderer.invoke('friends-device-roster-revoke', profileId, deviceId, rosterHead),
  publishFriendsOwnRoster: (profileId, rosterHead) => ipcRenderer.invoke('friends-device-roster-publish', profileId, rosterHead),
  refreshFriendsOwnRoster: profileId => ipcRenderer.invoke('friends-device-roster-refresh', profileId),
  renewFriendsOwnRoster: (profileId, rosterHead) => ipcRenderer.invoke('friends-device-roster-renew', profileId, rosterHead),
  issueFriendsRosterTransfer: (profileId, deviceId, rosterHead) => ipcRenderer.invoke('friends-device-roster-transfer-issue', profileId, deviceId, rosterHead),
  acceptFriendsRosterTransfer: (profileId, code) => ipcRenderer.invoke('friends-device-roster-transfer-accept', profileId, code),
  linkFriendsDevice: (...args) => ipcRenderer.invoke('friends-device-link', ...args),
  copyFriendsContactCard: profileId => ipcRenderer.invoke('friends-contact-card-copy', profileId),
  showFriendsContactCard: profileId => ipcRenderer.invoke('friends-contact-card-show', profileId),
  copyShownFriendsContactCard: (profileId, text) => ipcRenderer.invoke('friends-contact-card-copy-shown', profileId, text),
  inspectFriendsContactCard: text => ipcRenderer.invoke('friends-contact-card-inspect', text),
  previewFriendsFirstContact: (text, friendCode) => ipcRenderer.invoke('friends-first-contact-preview', text, friendCode),
  previewTemporaryFriendsFirstContact: (serverId, text, friendCode) =>
    ipcRenderer.invoke('friends-temp-first-contact-preview', serverId, text, friendCode),
  queueFriendsFirstContact: token => ipcRenderer.invoke('friends-first-contact-queue', token),
  issueTemporaryFriendsInvite: serverId => ipcRenderer.invoke('friends-temp-own-invite-issue', serverId),
  listTemporaryFriendsInvites: (serverId, cursor = null) => ipcRenderer.invoke('friends-temp-own-invite-list', serverId, cursor),
  revokeTemporaryFriendsInvite: (serverId, codeId) => ipcRenderer.invoke('friends-temp-own-invite-revoke', serverId, codeId),
  listFriendsOwnInviteRoutes: (profileId, cursor) => ipcRenderer.invoke('friends-own-invite-routes', profileId, cursor),
  listFriendsOwnInvites: (routeToken, cursor) => ipcRenderer.invoke('friends-own-invite-list', routeToken, cursor),
  issueFriendsOwnInvite: routeToken => ipcRenderer.invoke('friends-own-invite-issue', routeToken),
  revokeFriendsOwnInvite: token => ipcRenderer.invoke('friends-own-invite-revoke', token),
  previewFriendsRelayChoices: text => ipcRenderer.invoke('friends-relay-choice-preview', text),
  listFriendsRelaySelections: (cursor = null) => ipcRenderer.invoke('friends-relay-selections-list', cursor),
  readFriendsCommonCommunityHostPin: (peerId, bundle) => ipcRenderer.invoke('friends-common-community-host-pin-read', peerId, bundle),
  installFriendsCommonCommunityHostPin: (peerId, bundle, fingerprint) => ipcRenderer.invoke('friends-common-community-host-pin-install', peerId, bundle, fingerprint),
  readFriendsCommonCommunityAvailability: () => ipcRenderer.invoke('friends-common-community-availability'),
  activateFriendsCommonCommunity: (peerId, bundle) => ipcRenderer.invoke('friends-common-community-activate', peerId, bundle),
  revokeFriendsCommonCommunity: (peerId, bundle) => ipcRenderer.invoke('friends-common-community-revoke', peerId, bundle),
  readFriendsCommonCommunityCard: (peerId, bundle) => ipcRenderer.invoke('friends-common-community-card', peerId, bundle),
  readFriendsRelayDenylist: () => ipcRenderer.invoke('friends-relay-denylist-read'),
  changeFriendsRelayDenylist: input => ipcRenderer.invoke('friends-relay-denylist-change', input),
  setFriendsRelayAutoAdd: enabled => ipcRenderer.invoke('friends-relay-auto-add-set', enabled),
  copyFriendsRelayReport: input => ipcRenderer.invoke('friends-relay-report-copy', input),
  probeFriendsRelaySelection: (peerId, route) => ipcRenderer.invoke('friends-relay-selection-probe', { peerId, route }),
  listFriendsRelayCandidates: peerId => ipcRenderer.invoke('friends-relay-candidates-list', { peerId }),
  offerFriendsRelayCandidate: (peerId, token) => ipcRenderer.invoke('friends-relay-candidate-offer', { peerId, token }),
  checkFriendsRelayCandidate: (peerId, token) => ipcRenderer.invoke('friends-relay-candidate-check', { peerId, token }),
  confirmFriendsRelayCandidate: (peerId, token) => ipcRenderer.invoke('friends-relay-candidate-confirm', { peerId, token }),
  previewFriendsRelayRevocation: peerId => ipcRenderer.invoke('friends-relay-revoke-preview', peerId),
  applyFriendsRelayChoice: token => ipcRenderer.invoke('friends-relay-choice-apply', token),
  friendsRelayEnrollmentPreview: peerId => ipcRenderer.invoke('friends-relay-enrollment-preview', peerId),
  friendsRelayEnrollmentApply: token => ipcRenderer.invoke('friends-relay-enrollment-apply', token),
  friendsRelayLocalEnrollmentPreview: serverId => ipcRenderer.invoke('friends-relay-local-enrollment-preview', serverId),
  friendsRelayLocalEnrollmentApply: token => ipcRenderer.invoke('friends-relay-local-enrollment-apply', token),
  listTemporaryFriendsOwnDeviceSync: serverId => ipcRenderer.invoke('friends-temporary-own-device-sync-list', serverId),
  listTemporaryPostAcceptFriends: serverId => ipcRenderer.invoke('friends-temporary-postaccept-list', serverId),
  chooseTemporaryPostAcceptFriend: (serverId, peerId, peerDeviceId) =>
    ipcRenderer.invoke('friends-temporary-postaccept-choose', serverId, peerId, peerDeviceId),
  listTemporaryFriendsRelationships: serverId => ipcRenderer.invoke('friends-temporary-relationship-list', serverId),
  approveTemporaryFriendsRelationship: (serverId, deviceId, peerId) =>
    ipcRenderer.invoke('friends-temporary-relationship-approve', serverId, deviceId, peerId),
  listTemporaryFriendsDeliveryRenewals: serverId => ipcRenderer.invoke('friends-temporary-delivery-renewals', serverId),
  renewTemporaryFriendsDelivery: (serverId, peerId, peerDeviceId) =>
    ipcRenderer.invoke('friends-temporary-delivery-renew', serverId, peerId, peerDeviceId),
  changeTemporaryFriendsOwnDeviceSync: (serverId, peerDeviceId, action) =>
    ipcRenderer.invoke('friends-temporary-own-device-sync-change', serverId, peerDeviceId, action),
  queueTemporaryFriendsOwnDeviceTextTransfer: (serverId, peerDeviceId, peerId, role) =>
    ipcRenderer.invoke('friends-temporary-own-device-text-transfer', serverId, peerDeviceId, peerId, role),
  queueTemporaryFriendsOwnDeviceThumbnailTransfer: (serverId, peerDeviceId, peerId, role, messageId = null) =>
    ipcRenderer.invoke('friends-temporary-own-device-thumbnail-transfer', serverId, peerDeviceId, peerId, role, messageId),
  queueTemporaryFriendsOwnDeviceInteractiveTransfer: (serverId, peerDeviceId, peerId, role, category) =>
    ipcRenderer.invoke('friends-temporary-own-device-interactive-transfer', serverId, peerDeviceId, peerId, role, category),
  checkTemporaryFriendsOwnDeviceThumbnailSource: (serverId, peerDeviceId, peerId, messageId) =>
    ipcRenderer.invoke('friends-temporary-own-device-thumbnail-source', serverId, peerDeviceId, peerId, messageId),
  friendsRelayInvitationPreview: code => ipcRenderer.invoke('friends-relay-invitation-preview', code),
  friendsRelayInvitationApply: token => ipcRenderer.invoke('friends-relay-invitation-apply', token),
  readFriendsHistory: (peerId, cursor = null) => ipcRenderer.invoke('friends-history-read', { peerId, cursor }),
  saveFriendsAttachment: input => ipcRenderer.invoke('friends-attachment-save', input),
  requestFriendsAttachmentDownload: input => ipcRenderer.invoke('friends-attachment-request-download', input),
  previewFriendsAttachment: input => ipcRenderer.invoke('friends-attachment-preview', input),
  queueFriendsAttachment: input => ipcRenderer.invoke('friends-attachment-queue', input),
  getFriendsGalleryDraft: input => ipcRenderer.invoke('friends-gallery-get', input),
  selectFriendsGallery: input => ipcRenderer.invoke('friends-gallery-select', input),
  pasteFriendsGallery: async input => {
    if (!input || typeof input !== 'object' || Array.isArray(input)) return { status: 'unavailable' };
    const hasDraft = Object.hasOwn(input, 'draftToken');
    const fields = ['peerId', 'token', 'files', ...(hasDraft ? ['draftToken'] : [])];
    if (Reflect.ownKeys(input).length !== fields.length || !fields.every(field => Object.hasOwn(input, field))) {
      return { status: 'unavailable' };
    }
    const { peerId, token, draftToken, files } = input;
    if (typeof peerId !== 'string' || peerId.length !== 64 || !/^[a-f0-9]{64}$/.test(peerId) ||
        typeof token !== 'string' || token.length !== 32 || !/^[a-f0-9]{32}$/.test(token) ||
        (hasDraft && (typeof draftToken !== 'string' || draftToken.length !== 32 || !/^[a-f0-9]{32}$/.test(draftToken)))) {
      return { status: 'unavailable' };
    }
    if (!Array.isArray(files) || files.length < 1 || files.length > 10) return { status: 'unavailable' };
    if (Reflect.ownKeys(files).length !== files.length + 1) return { status: 'unavailable' };
    let total = 0;
    const selected = [];
    for (const file of files) {
      if (!file || typeof file !== 'object' || Reflect.ownKeys(file).length !== 2 ||
          !Object.hasOwn(file, 'name') || !Object.hasOwn(file, 'bytes')) return { status: 'unavailable' };
      const { name, bytes } = file;
      if (!(bytes instanceof Uint8Array) || !(bytes.buffer instanceof ArrayBuffer) ||
          bytes.byteOffset !== 0 || bytes.byteLength !== bytes.buffer.byteLength ||
          bytes.byteLength === 0 || typeof name !== 'string' || name.length > 255 || !name.isWellFormed() ||
          name.trim().length === 0 || name === '.' || name === '..' || /[<>:"/\\|?*\x00-\x1f\x7f\p{Bidi_Control}]/u.test(name) ||
          new TextEncoder().encode(name).byteLength > 255) return { status: 'unavailable' };
      total += bytes.byteLength;
      if (total > 16 * 1024 * 1024) return { status: 'unavailable' };
      selected.push({ name, bytes });
    }
    return ipcRenderer.invoke('friends-gallery-paste', { peerId, token, ...(hasDraft && { draftToken }), files: selected });
  },
  removeFriendsGalleryAttachment: input => ipcRenderer.invoke('friends-gallery-remove', input),
  cancelFriendsGallery: input => ipcRenderer.invoke('friends-gallery-cancel', input),
  sendFriendsGallery: input => ipcRenderer.invoke('friends-gallery-send', input),
  closeFriendsGalleryAudience: input => ipcRenderer.invoke('friends-gallery-close', input),
  queueFriendsVoice: async input => {
    const { peerId, token, mediaType, bytes } = input ?? {};
    if (typeof peerId !== 'string' || !/^[a-f0-9]{64}$/.test(peerId) ||
        typeof token !== 'string' || !/^[a-f0-9]{32}$/.test(token) ||
        !['audio/webm', 'audio/ogg'].includes(mediaType) || !(bytes instanceof Uint8Array) ||
        !(bytes.buffer instanceof ArrayBuffer) || bytes.byteLength === 0 || bytes.byteLength > 1_900_000) {
      return { status: 'unavailable' };
    }
    const owned = new Uint8Array(bytes);
    try { return await ipcRenderer.invoke('friends-voice-queue', { peerId, token, mediaType, bytes: owned }); }
    finally { owned.fill(0); }
  },
  actOnFriendsInteractiveMessage: input => ipcRenderer.invoke('friends-interactive-act', input),
  createFriendsInteractiveMessage: input => ipcRenderer.invoke('friends-interactive-create', input),
  retryFriendsAttachment: input => ipcRenderer.invoke('friends-attachment-retry', input),
  copyFriendsMessageText: text => ipcRenderer.invoke('friends-message-text-copy', text),
  removeFriendsHistoryMessage: (peerId, messageId, direction) => ipcRenderer.invoke('friends-history-remove',
    direction === undefined ? { peerId, messageId } : { peerId, messageId, direction }),
  clearFriendsHistory: (peerId, scope) => ipcRenderer.invoke('friends-history-clear',
    scope === undefined ? { peerId } : { peerId, scope }),
  setFriendsMessageBookmark: (peerId, messageId, bookmarked, direction) =>
    ipcRenderer.invoke('friends-history-bookmark-set', { peerId, messageId, bookmarked, ...(direction !== undefined && { direction }) }),
  listFriendsMessageBookmarks: (peerId, cursor = null) => ipcRenderer.invoke('friends-history-bookmark-list', { peerId, cursor }),
  getFriendsNotificationPreferences: (peerId) => ipcRenderer.invoke('friends-notification-preferences-get', { peerId }),
  getFriendsWindowsNotificationCapabilities: () => ipcRenderer.invoke('friends-windows-notification-capabilities'),
  getFriendsReadReceiptPreferences: (peerId) => ipcRenderer.invoke('friends-read-receipt-preferences-get', { peerId }),
  setFriendsReadReceiptPreferences: (peerId, mode) => ipcRenderer.invoke('friends-read-receipt-preferences-set', { peerId, mode }),
  setFriendsNotificationPreferences: (peerId, mode, preview, mute) =>
    ipcRenderer.invoke('friends-notification-preferences-set', { peerId, mode, preview, mute }),
  getFriendsSystemAccess: () => ipcRenderer.invoke('friends-system-access-get'),
  unlockPaw: () => ipcRenderer.invoke('paw-lock-unlock'),
  repairPawLock: () => ipcRenderer.invoke('paw-lock-repair'),
  getPawLockSettings: () => ipcRenderer.invoke('paw-lock-settings-get'),
  changePawLockSettings: request => ipcRenderer.invoke('paw-lock-settings-change', request),
  lockPaw: () => ipcRenderer.invoke('paw-lock-manual'),
  openPawWindowsSignInSettings: () => ipcRenderer.invoke('paw-lock-signin-settings'),
  onFriendsSystemAccessChanged: callback => listen('friends-system-access-changed', callback),
  searchFriendsHistory: (peerId, query, cursor = null, filters) => ipcRenderer.invoke('friends-history-search',
    { peerId, query, cursor, ...(filters === undefined ? {} : { filters }) }),
  openFriendsConversation: (peerId, cursor = null) => ipcRenderer.invoke('friends-conversation-open', { peerId, cursor }),
  resumeFriendsConversation: () => ipcRenderer.invoke('friends-conversation-resume'),
  markFriendsConversationRead: token => ipcRenderer.invoke('friends-conversation-mark-read', token),
  setFriendsContactAlias: (peerId, alias) => ipcRenderer.invoke('friends-contact-alias-set', { peerId, alias }),
  setFriendsContactIdentityConfirmation: (peerId, fingerprint) =>
    ipcRenderer.invoke('friends-contact-identity-confirmation-set', { peerId, fingerprint }),
  setFriendsContactFavorite: (peerId, favorite) => ipcRenderer.invoke('friends-contact-favorite-set', { peerId, favorite }),
  setFriendsContactHidden: (peerId, hidden) => ipcRenderer.invoke('friends-contact-hidden-set', { peerId, hidden }),
  saveFriendsDraft: (peerId, text, token) => ipcRenderer.invoke('friends-conversation-draft-save', { peerId, text, token }),
  prepareFriendsLinkPreview: input => {
    const { peerId, token, text, href } = input ?? {};
    if (typeof peerId !== 'string' || !/^[a-f0-9]{64}$/.test(peerId) ||
        typeof token !== 'string' || !/^[a-f0-9]{32}$/.test(token) ||
        typeof text !== 'string' || text.length > 4096 ||
        typeof href !== 'string' || href.length > 2048) return Promise.resolve({ status: 'unavailable' });
    return ipcRenderer.invoke('friends-link-preview-prepare', { peerId, token, text, href });
  },
  sendFriendsConversation: (peerId, text, token, replyTo) => ipcRenderer.invoke('friends-conversation-send',
    { peerId, text, token, ...(replyTo === undefined ? {} : { replyTo }) }),
  listFriendsAlternateDevices: (peerId, token) => ipcRenderer.invoke('friends-alternate-devices', { peerId, token }),
  requestFriendsAlternateDevice: (peerId, token) => ipcRenderer.invoke('friends-alternate-request', { peerId, token }),
  listFriendsAlternateInvitations: (peerId, token) => ipcRenderer.invoke('friends-alternate-invitations', { peerId, token }),
  acceptFriendsAlternateInvitation: (peerId, token) => ipcRenderer.invoke('friends-alternate-accept', { peerId, token }),
  listFriendsAlternateSendTarget: (peerId, token) => ipcRenderer.invoke('friends-alternate-send-target', { peerId, token }),
  sendFriendsAlternateText: (peerId, text, token) => ipcRenderer.invoke('friends-alternate-send', { peerId, text, token }),
  listFriendsStandbySendTarget: (peerId, token) => ipcRenderer.invoke('friends-standby-send-target', { peerId, token }),
  sendFriendsStandbyText: (peerId, text, token) => ipcRenderer.invoke('friends-standby-send', { peerId, text, token }),
  readFriendsRelayDiagnostics: (peerId, token) => ipcRenderer.invoke('friends-relay-diagnostics', { peerId, token }),
  readFriendsConversationUpdates: (peerId, token, cursor, attachmentMessageIds) =>
    ipcRenderer.invoke('friends-conversation-updates', { peerId, token, cursor,
      ...(attachmentMessageIds === undefined ? {} : { attachmentMessageIds }) }),
  readFriendsDeliveryStatuses: (peerId, token, messageIds) =>
    ipcRenderer.invoke('friends-conversation-delivery-status', { peerId, token, messageIds }),
  retryFriendsText: input => ipcRenderer.invoke('friends-conversation-retry-text', input),
  restoreFriendsPendingTextDraft: input => ipcRenderer.invoke('friends-conversation-restore-pending-draft', input),
  mutateFriendsText: input => ipcRenderer.invoke('friends-conversation-mutate-text', input),
  setFriendsSharedPin: input => ipcRenderer.invoke('friends-conversation-set-pin', input),
  readFriendsSharedPins: input => ipcRenderer.invoke('friends-conversation-read-pins', input),
  listFriendsSharedPins: input => ipcRenderer.invoke('friends-conversation-list-pins', input),
  listFriendsConversations: (cursor = null) => ipcRenderer.invoke('friends-conversations-list', { cursor }),
  listFriendsContacts: (cursor = null, hiddenOnly, query, onlineOnly) => ipcRenderer.invoke('friends-contacts-list',
    { cursor, ...(hiddenOnly === undefined ? {} : { hiddenOnly }), ...(query === undefined ? {} : { query }),
      ...(onlineOnly === undefined ? {} : { onlineOnly }) }),
  listFriendsRequests: (cursor = null, _hiddenOnly, query) => ipcRenderer.invoke('friends-requests-list',
    { cursor, ...(query === undefined ? {} : { query }) }),
  resolveFriendsRequest: (peerId, token, kind) => ipcRenderer.invoke('friends-request-resolve', { peerId, token, kind }),
  cancelFriendsUnstagedRequest: (peerId, token) => ipcRenderer.invoke('friends-request-cancel-local', { peerId, token }),
  initializeFriendsStorage: () => ipcRenderer.invoke('friends-storage-initialize'),
  onFriendsHistoryCleared: callback => listen('friends-history-cleared', callback),
  onFriendsDirectoryChanged: callback => listen('friends-directory-changed', callback),
  getFriendsBadges: () => ipcRenderer.invoke('friends-badges-get'),
  onFriendsBadgesChanged: callback => listen('friends-badges-changed', callback),
  recordClientPerformance: (stage, ms) => { void ipcRenderer.invoke('client-performance', stage, ms).catch(() => {}); },
  onMembershipServerEvent: callback=>listen('membership-server-event',callback),
  onMembershipLiveStatus: callback=>listen('membership-live-status',callback),
  onMembershipProtectedEvent: callback=>listen('membership-protected-event',callback),
  onMembershipChatChanged: callback=>listen('membership-chat-changed',callback),
  onMembershipChanged: callback=>listen('membership-changed',callback),
  onMembershipVoiceLost: callback=>listen('membership-voice-lost',callback),
  onMembershipOpenChannel: callback=>listen('membership-open-channel',callback),
  onFriendsNotificationOpen: callback => listen('friends-notification-open', callback),
  copyChatText: text => ipcRenderer.invoke('chat-text-copy', text),
  copyChatImage: input => ipcRenderer.invoke('chat-image-copy', input),
  saveChatImage: input => ipcRenderer.invoke('chat-image-save', input),
  windowActive: () => ipcRenderer.invoke('window-active'),
  screenCaptureSources: kind => ipcRenderer.invoke('screen-capture-sources', kind),
  selectScreenCapture: (id, audio, applicationAudio) => ipcRenderer.invoke('screen-capture-select', id, audio, applicationAudio),
  readApplicationAudio: () => ipcRenderer.invoke('screen-capture-application-audio'),
  clearScreenCapture: () => ipcRenderer.invoke('screen-capture-clear'),
  screenCaptureWindowStatus: () => ipcRenderer.invoke('screen-capture-window-status'),
  releaseScreenCapture: () => ipcRenderer.invoke('screen-capture-release'),
  ...(process.argv.includes('--pawtalk-screen-diagnostics') && {
    recordScreenShareDiagnostic: (stage, data) => { void ipcRenderer.invoke('screen-share-diagnostic', stage, data).catch(() => {}); },
  }),
  onWindowActive: (fn) => listen('window-active-changed', fn),
  getStartInTray: () => ipcRenderer.invoke('start-in-tray-get'),
  setStartInTray: (value) => ipcRenderer.invoke('start-in-tray-set', value),
  getAutoStart: () => ipcRenderer.invoke('autostart-get'),
  setAutoStart: (enabled) => ipcRenderer.invoke('autostart-set', enabled),
  getLanguage: () => ipcRenderer.invoke('language-get'),
  setLanguage: (value) => ipcRenderer.invoke('language-set', value),
  updateState: () => ipcRenderer.invoke('update-state'),
  setUpdateRooms: rooms => ipcRenderer.invoke('update-rooms-set', rooms),
  getAutoUpdate: () => ipcRenderer.invoke('update-preference-get'),
  setAutoUpdate: value => ipcRenderer.invoke('update-preference-set', value),
  getUpdateChannel: () => ipcRenderer.invoke('update-channel-get'),
  setUpdateChannel: value => ipcRenderer.invoke('update-channel-set', value),
  checkUpdate: () => ipcRenderer.invoke('update-check'),
  installUpdate: () => ipcRenderer.invoke('update-install'),
  onUpdate: (fn) => listen('update-changed', fn),
  copyDiagnosticCommand: (address) => ipcRenderer.invoke('diagnostic-command-copy', address),
  copyInvitation: (address) => ipcRenderer.invoke('invitation-copy', address),
  pendingInvitation: () => ipcRenderer.invoke('invitation-pending'),
  onInvitation: (fn) => listen('invitation', fn),
  startHost: (input) => invokeHost('host-start', input),
  stopHost: () => invokeHost('host-stop'),
  hostStatus: () => ipcRenderer.invoke('host-status'),
  checkHost: (port) => invokeHost('host-check', port),
  cancelHostCheck: () => invokeHost('host-check-cancel'),
  onHostChanged: (fn) => listen('host-changed', fn),
  diagnose: (address) => ipcRenderer.invoke('connection-diagnose', address),
  capabilities: () => ipcRenderer.invoke('capabilities'),
  configureKeys: (input) => ipcRenderer.invoke('configure-keys', input),
  duck: (input) => ipcRenderer.invoke('duck', input),
  onPtt: (fn) => listen('ptt', fn),
  onAction: (fn) => listen('action', fn),
  onSuspend: (fn) => listen('suspend', fn),
});
