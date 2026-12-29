import assert from 'node:assert/strict';
import test from 'node:test';
import { jpeg } from './fixtures/dm-attachment-preview.mjs';
import historyService from '../electron/friends-history-service.cjs';
import storeIdentity from '../electron/friends-protected-store-identity.cjs';

const { registerFriendsHistoryIPC, createFriendsHistoryService } = historyService;
const channel = 'friends-history-read';
const searchChannel = 'friends-history-search';
const removeChannel = 'friends-history-remove';
const clearChannel = 'friends-history-clear';
const bookmarkSetChannel = 'friends-history-bookmark-set';
const bookmarkListChannel = 'friends-history-bookmark-list';
const notificationGetChannel = 'friends-notification-preferences-get';
const notificationSetChannel = 'friends-notification-preferences-set';
const receiptPreferencesGetChannel = 'friends-read-receipt-preferences-get';
const receiptPreferencesSetChannel = 'friends-read-receipt-preferences-set';
const listChannel = 'friends-conversations-list';
const openChannel = 'friends-conversation-open';
const resumeChannel = 'friends-conversation-resume';
const markChannel = 'friends-conversation-mark-read';
const draftChannel = 'friends-conversation-draft-save';
const restoreDraftChannel = 'friends-conversation-restore-pending-draft';
const sendChannel = 'friends-conversation-send';
const interactiveChannel = 'friends-interactive-act';
const createInteractiveChannel = 'friends-interactive-create';
const deliveryChannel = 'friends-conversation-delivery-status';
const updatesChannel = 'friends-conversation-updates';
const contactsChannel = 'friends-contacts-list';
const aliasChannel = 'friends-contact-alias-set';
const identityConfirmationChannel = 'friends-contact-identity-confirmation-set';
const favoriteChannel = 'friends-contact-favorite-set';
const hiddenChannel = 'friends-contact-hidden-set';
const requestsChannel = 'friends-requests-list';
const resolveRequestChannel = 'friends-request-resolve';
const cancelLocalRequestChannel = 'friends-request-cancel-local';
const blockedChannel = 'friends-blocked-list';
const relationshipGetChannel = 'friends-relationship-get';
const relationshipChangeChannel = 'friends-relationship-change';
const initializeChannel = 'friends-storage-initialize';
const alternateDevicesChannel = 'friends-alternate-devices';
const alternateRequestChannel = 'friends-alternate-request';
const alternateInvitationsChannel = 'friends-alternate-invitations';
const alternateAcceptChannel = 'friends-alternate-accept';
const alternateSendTargetChannel = 'friends-alternate-send-target';
const alternateSendChannel = 'friends-alternate-send';
const standbyTargetChannel = 'friends-standby-send-target';
const standbySendChannel = 'friends-standby-send';
const relayDiagnosticsChannel = 'friends-relay-diagnostics';
const peerProfileGetChannel = 'friends-peer-profile-get';
const profileShareChannel = 'friends-peer-profile-share';
const profilePublicationChannel = 'friends-peer-profile-publication';
const relaySelectionProbeChannel = 'friends-relay-selection-probe';
const copyTextChannel = 'friends-message-text-copy';
const saveAttachmentChannel = 'friends-attachment-save';
const queueAttachmentChannel = 'friends-attachment-queue';
const queueVoiceChannel = 'friends-voice-queue';
const linkPreviewChannel = 'friends-link-preview-prepare';
const retryAttachmentChannel = 'friends-attachment-retry';
const requestDownloadChannel = 'friends-attachment-request-download';
const previewAttachmentChannel = 'friends-attachment-preview';
const listPage = { status: 'ready', peers: ['a'.repeat(64)], nextCursor: null };
const request = Object.freeze({ peerId: 'a'.repeat(64), cursor: null });
const page = Object.freeze({
  status: 'ready',
  items: Object.freeze([{ messageId: 'b'.repeat(64), text: 'synthetic private history', sequence: 1 }]),
  nextCursor: null,
});

function fixture(read = async () => page, mayReply = () => true,
  sendResult = { status: 'queued', messageId: 'b'.repeat(64), sendToken: 'd'.repeat(32) },
  attachment = {}) {
  const handlers = new Map();
  const reads = [];
  const searches = [];
  const removals = [];
  const clears = [];
  const bookmarks = [];
  const lists = [];
  const directories = [];
  const conversations = [];
  const aliasRequests = [];
  const identityConfirmationRequests = [];
  const favoriteRequests = [];
  const hiddenRequests = [];
  const notificationRequests = [];
  const relationships = [];
  const starts = [];
  const checks = [];
  const clipboardWrites = [];
  const denied = new Error('Unauthorized IPC');
  const event = { allowed: true };
  registerFriendsHistoryIPC({
    ipcMain: { handle(name, handler) {
      assert.equal(handlers.has(name), false);
      handlers.set(name, handler);
    } },
    authorized(sender) {
      assert.equal(sender, event, 'both checks must authorize the same invoker');
      checks.push(sender.allowed);
      if (!sender.allowed) throw denied;
    },
    clipboard: { writeText: text => clipboardWrites.push(text) },
    captureAttachmentDocument: attachment.capture,
    captureGalleryDocument: attachment.captureGallery,
    confirmRelayCandidate: attachment.showCandidatePrompt,
    onPawActivity: attachment.onPawActivity,
    history: {
      guardReply: () => mayReply,
      galleryAction: attachment.galleryAction,
      listAlternateDevices: attachment.alternateList,
      requestAlternateDevice: attachment.alternateRequest,
      listAlternateInvitations: attachment.alternateInvitations,
      acceptAlternateInvitation: attachment.alternateAccept,
      listAlternateSendTarget: attachment.alternateSendTarget,
      sendAlternateText: attachment.alternateSend,
      listStandbySendTarget: attachment.standbyTarget,
      sendStandbyText: attachment.standbySend,
      relayDiagnostics: attachment.relayDiagnostics,
      getPeerProfile: attachment.getPeerProfile,
      shareProfile: attachment.shareProfile,
      getProfilePublication: attachment.getProfilePublication,
      probeRelaySelection: attachment.probeRelaySelection,
      listRelayCandidates: attachment.listRelayCandidates,
      offerRelayCandidate: attachment.offerRelayCandidate,
      checkRelayCandidate: attachment.checkRelayCandidate,
      confirmRelayCandidate: attachment.confirmRelayCandidate,
      saveAttachment: attachment.save,
      requestAttachmentDownload: attachment.requestDownload,
      queueAttachment: attachment.queue,
      queueVoiceAttachment: attachment.queueVoice,
      retryAttachment: attachment.retry,
      retryText: attachment.retryText,
      restorePendingTextDraft: attachment.restorePendingTextDraft,
      mutateText: attachment.mutateText,
      setSharedPin: attachment.setSharedPin,
      readSharedPins: attachment.readSharedPins,
      listSharedPins: attachment.listSharedPins,
      previewAttachment: attachment.preview,
      prepareLinkPreview: attachment.prepareLinkPreview,
      async initialize(...args) {
        starts.push(args);
        return { status: 'initialized' };
      },
      async list(...args) {
        lists.push(args);
        return listPage;
      },
      async conversation(...args) {
        conversations.push(['open', ...args]);
        return { ...page, peerId: request.peerId };
      },
      async resumeConversation(...args) {
        conversations.push(['resume', ...args]);
        return { status: 'none' };
      },
      async markConversationRead(...args) {
        conversations.push(['mark', ...args]);
        return { status: 'marked' };
      },
      async saveConversationDraft(...args) {
        conversations.push(['draft', ...args]);
        return { status: 'saved' };
      },
      async sendConversation(...args) {
        conversations.push(['send', ...args]);
        return sendResult;
      },
      async actOnInteractiveMessage(...args) {
        conversations.push(['interactive', ...args]);
        return { status: 'queued' };
      },
      async createInteractiveMessage(...args) {
        conversations.push(['create interactive', ...args]);
        return { status: 'queued' };
      },
      async deliveryStatuses(...args) {
        conversations.push(['delivery', ...args]);
        return { status: 'ready', items: [{ messageId: 'b'.repeat(64), deliveryStatus: 'device-delivered' }] };
      },
      async readConversationUpdates(...args) {
        conversations.push(['updates', ...args]);
        return { status: 'ready', items: [], updateCursor: 'b'.repeat(32), hasMore: false };
      },
      async friends(...args) {
        directories.push(['friends', ...args]);
        return { status: 'ready', rows: [{ peerId: request.peerId }], nextCursor: null };
      },
      async setContactAlias(...args) {
        aliasRequests.push(args);
        return { status: 'updated', alias: args[0].alias };
      },
      async setContactIdentityConfirmation(...args) {
        identityConfirmationRequests.push(args);
        const { peerId, fingerprint } = args[0];
        if (fingerprint !== null && fingerprint !== peerId) return { status: 'mismatch' };
        return { status: 'updated', identityConfirmed: fingerprint !== null };
      },
      async setContactFavorite(...args) {
        favoriteRequests.push(args);
        return { status: 'updated', favorite: args[0].favorite };
      },
      async setContactHidden(...args) {
        hiddenRequests.push(args);
        return { status: 'updated', hidden: args[0].hidden };
      },
      async requests(...args) {
        directories.push(['requests', ...args]);
        return { status: 'ready', rows: [], nextCursor: null };
      },
      async resolveRequest(...args) {
        directories.push(['resolve-request', ...args]);
        return { status: 'queued' };
      },
      async cancelLocalRequest(...args) {
        directories.push(['cancel-local-request', ...args]);
        return { status: 'cancelled' };
      },
      async blocked(...args) {
        directories.push(['blocked', ...args]);
        return { status: 'ready', rows: [{ peerId: request.peerId }], nextCursor: null };
      },
      async getRelationship(...args) {
        relationships.push(['get', ...args]);
        return { status: 'ready', relationship: 'friends', token: 'a'.repeat(32) };
      },
      async changeRelationship(...args) {
        relationships.push(['change', ...args]);
        return { status: 'updated' };
      },
      read(...args) {
        reads.push(args);
        return read(...args);
      },
      async search(...args) {
        searches.push(args);
        return { ...page, items: page.items.map(item => ({ ...item, peerId: request.peerId })) };
      },
      async remove(...args) {
        removals.push(args);
        return { status: 'removed' };
      },
      async clear(...args) {
        clears.push(args);
        return { status: 'cleared' };
      },
      async setBookmark(...args) {
        bookmarks.push(['set', ...args]);
        return { status: 'updated', bookmarked: args[0].bookmarked };
      },
      async bookmarks(...args) {
        bookmarks.push(['list', ...args]);
        return { ...page, items: page.items.map(item => ({ ...item, bookmarked: true })) };
      },
      async getNotificationPreferences(...args) {
        notificationRequests.push(['get', ...args]);
        return { status: 'ready', preferences: { mode: 'all', preview: 'generic', muteUntilMs: null } };
      },
      async setNotificationPreferences(...args) {
        notificationRequests.push(['set', ...args]);
        return { status: 'updated', preferences: { mode: args[0].mode, preview: args[0].preview, muteUntilMs: null } };
      },
      async getReadReceiptPreferences() {
        return { status: 'ready', mode: 'on', effective: true };
      },
      async setReadReceiptPreferences() {
        return { status: 'updated', mode: 'off', effective: false };
      },
    },
  });
  assert.deepEqual([...handlers.keys()], [channel, searchChannel, removeChannel, clearChannel, bookmarkSetChannel, bookmarkListChannel,
    notificationGetChannel, notificationSetChannel, receiptPreferencesGetChannel, receiptPreferencesSetChannel, listChannel, openChannel,
    resumeChannel, markChannel, draftChannel, sendChannel, interactiveChannel, createInteractiveChannel, deliveryChannel, updatesChannel,
    contactsChannel, aliasChannel, identityConfirmationChannel, favoriteChannel, hiddenChannel,
    requestsChannel, resolveRequestChannel, cancelLocalRequestChannel, blockedChannel, relationshipGetChannel, relationshipChangeChannel,
    initializeChannel, 'friends-relay-candidates-list', 'friends-relay-candidate-check', 'friends-relay-candidate-offer', linkPreviewChannel,
    'friends-relay-candidate-confirm',
    'friends-conversation-retry-text', restoreDraftChannel, 'friends-conversation-mutate-text',
    'friends-conversation-set-pin', 'friends-conversation-read-pins', 'friends-conversation-list-pins',
    alternateDevicesChannel, alternateRequestChannel, alternateInvitationsChannel, alternateAcceptChannel,
    alternateSendTargetChannel, alternateSendChannel, standbyTargetChannel, standbySendChannel, relayDiagnosticsChannel, peerProfileGetChannel, profileShareChannel, profilePublicationChannel,
    relaySelectionProbeChannel, copyTextChannel, saveAttachmentChannel, requestDownloadChannel,
    queueAttachmentChannel, retryAttachmentChannel, queueVoiceChannel,
    ...(attachment.captureGallery ? ['friends-gallery-get', 'friends-gallery-select', 'friends-gallery-paste', 'friends-gallery-remove', 'friends-gallery-cancel',
      'friends-gallery-send', 'friends-gallery-close'] : []),
    previewAttachmentChannel]);
  const handler = handlers.get(channel);
  return {
    event, reads, searches, removals, clears, bookmarks, lists, starts, checks, denied, directories, conversations,
    aliasRequests, identityConfirmationRequests, favoriteRequests, hiddenRequests, notificationRequests, relationships, clipboardWrites,
    interactive: (...args) => handlers.get(interactiveChannel)(event, ...args),
    createInteractive: (...args) => handlers.get(createInteractiveChannel)(event, ...args),
    alternateList: (...args) => handlers.get(alternateDevicesChannel)(event, ...args),
    alternateRequest: (...args) => handlers.get(alternateRequestChannel)(event, ...args),
    alternateInvitations: (...args) => handlers.get(alternateInvitationsChannel)(event, ...args),
    alternateAccept: (...args) => handlers.get(alternateAcceptChannel)(event, ...args),
    alternateSendTarget: (...args) => handlers.get(alternateSendTargetChannel)(event, ...args),
    alternateSend: (...args) => handlers.get(alternateSendChannel)(event, ...args),
    standbyTarget: (...args) => handlers.get(standbyTargetChannel)(event, ...args),
    standbySend: (...args) => handlers.get(standbySendChannel)(event, ...args),
    relayDiagnostics: (...args) => handlers.get(relayDiagnosticsChannel)(event, ...args),
    getPeerProfile: (...args) => handlers.get(peerProfileGetChannel)(event, ...args),
    shareProfile: (...args) => handlers.get(profileShareChannel)(event, ...args),
    profilePublication: (...args) => handlers.get(profilePublicationChannel)(event, ...args),
    probeRelaySelection: (...args) => handlers.get(relaySelectionProbeChannel)(event, ...args),
    listRelayCandidates: (...args) => handlers.get('friends-relay-candidates-list')(event, ...args),
    offerRelayCandidate: (...args) => handlers.get('friends-relay-candidate-offer')(event, ...args),
    checkRelayCandidate: (...args) => handlers.get('friends-relay-candidate-check')(event, ...args),
    confirmRelayCandidate: (...args) => handlers.get('friends-relay-candidate-confirm')(event, ...args),
    copyText: (...args) => handlers.get(copyTextChannel)(event, ...args),
    saveAttachment: (...args) => handlers.get(saveAttachmentChannel)(event, ...args),
    requestDownload: (...args) => handlers.get(requestDownloadChannel)(event, ...args),
    queueAttachment: (...args) => handlers.get(queueAttachmentChannel)(event, ...args),
    gallery: (action, ...args) => handlers.get(`friends-gallery-${action}`)?.(event, ...args),
    queueVoice: (...args) => handlers.get(queueVoiceChannel)(event, ...args),
    prepareLinkPreview: (...args) => handlers.get(linkPreviewChannel)(event, ...args),
    retryAttachment: (...args) => handlers.get(retryAttachmentChannel)(event, ...args),
    conversationAction: (action, ...args) => handlers.get(action)(event, ...args),
    previewAttachment: (...args) => handlers.get(previewAttachmentChannel)(event, ...args),
    search: (...args) => Promise.resolve().then(() => handlers.get(searchChannel)(event, ...args)),
    remove: (...args) => Promise.resolve().then(() => handlers.get(removeChannel)(event, ...args)),
    clear: (...args) => Promise.resolve().then(() => handlers.get(clearChannel)(event, ...args)),
    setBookmark: (...args) => Promise.resolve().then(() => handlers.get(bookmarkSetChannel)(event, ...args)),
    listBookmarks: (...args) => Promise.resolve().then(() => handlers.get(bookmarkListChannel)(event, ...args)),
    getNotificationPreferences: (...args) => Promise.resolve().then(() => handlers.get(notificationGetChannel)(event, ...args)),
    setNotificationPreferences: (...args) => Promise.resolve().then(() => handlers.get(notificationSetChannel)(event, ...args)),
    getReceiptPreferences: (...args) => handlers.get(receiptPreferencesGetChannel)(event, ...args),
    setReceiptPreferences: (...args) => handlers.get(receiptPreferencesSetChannel)(event, ...args),
    setAlias: (...args) => Promise.resolve().then(() => handlers.get(aliasChannel)(event, ...args)),
    setIdentityConfirmation: (...args) => handlers.get(identityConfirmationChannel)(event, ...args),
    setFavorite: (...args) => Promise.resolve().then(() => handlers.get(favoriteChannel)(event, ...args)),
    setHidden: (...args) => Promise.resolve().then(() => handlers.get(hiddenChannel)(event, ...args)),
    open: (...args) => Promise.resolve().then(() => handlers.get(openChannel)(event, ...args)),
    resume: (...args) => Promise.resolve().then(() => handlers.get(resumeChannel)(event, ...args)),
    mark: (...args) => Promise.resolve().then(() => handlers.get(markChannel)(event, ...args)),
    saveDraft: (...args) => Promise.resolve().then(() => handlers.get(draftChannel)(event, ...args)),
    send: (...args) => Promise.resolve().then(() => handlers.get(sendChannel)(event, ...args)),
    delivery: (...args) => Promise.resolve().then(() => handlers.get(deliveryChannel)(event, ...args)),
    updates: (...args) => Promise.resolve().then(() => handlers.get(updatesChannel)(event, ...args)),
    contacts: (...args) => Promise.resolve().then(() => handlers.get(contactsChannel)(event, ...args)),
    requests: (...args) => Promise.resolve().then(() => handlers.get(requestsChannel)(event, ...args)),
    resolveRequest: (...args) => Promise.resolve().then(() => handlers.get(resolveRequestChannel)(event, ...args)),
    cancelLocalRequest: (...args) => Promise.resolve().then(() => handlers.get(cancelLocalRequestChannel)(event, ...args)),
    blocked: (...args) => Promise.resolve().then(() => handlers.get(blockedChannel)(event, ...args)),
    getRelationship: (...args) => Promise.resolve().then(() => handlers.get(relationshipGetChannel)(event, ...args)),
    changeRelationship: (...args) => Promise.resolve().then(() => handlers.get(relationshipChangeChannel)(event, ...args)),
    initialize: (...args) => Promise.resolve().then(() => handlers.get(initializeChannel)(event, ...args)),
    invokeList: (...args) => Promise.resolve().then(() => handlers.get(listChannel)(event, ...args)),
    invoke: (...args) => Promise.resolve().then(() => handler(event, ...args)),
  };
}

test('Friends message copy authorizes the sender, bounds UTF-8 and rechecks foreground before the write', async () => {
  let foreground = true;
  const { copyText, clipboardWrites, event, denied } = fixture(async () => page, () => foreground);
  const text = '🐾'.repeat(16 * 1024);
  assert.equal(Buffer.byteLength(text, 'utf8'), 64 * 1024);
  assert.equal(await copyText(text), undefined);
  for (const args of [[], [text, null], [''], [123], [text + 'x'], ['x'.repeat(64 * 1024 + 1)]]) {
    await assert.rejects(copyText(...args), /FRIENDS_MESSAGE_COPY_INVALID_INPUT/);
  }
  foreground = false;
  await assert.rejects(copyText('synthetic blocked clipboard text'), /FRIENDS_MESSAGE_COPY_UNAVAILABLE/);
  event.allowed = false;
  await assert.rejects(copyText('synthetic unauthorized clipboard text'), denied);
  assert.deepEqual(clipboardWrites, [text]);
});

test('a late history result with an unrecognized status cannot disclose private fields after Paw Lock', async () => {
  let allowed = true;
  let reply = Promise.withResolvers();
  const setup = fixture(() => reply.promise, () => allowed);
  const privateResult = { status: 'needs-user', text: 'synthetic private history' };
  const pending = setup.invoke(request);
  await Promise.resolve();
  allowed = false;
  reply.resolve(privateResult);
  assert.deepEqual(await pending, { status: 'locked' });

  allowed = true;
  reply = Promise.withResolvers();
  const current = setup.invoke(request);
  reply.resolve(privateResult);
  assert.deepEqual(await current, privateResult, 'a current response keeps its original status shape');
});

test('attachment Save As IPC accepts only target IDs from the authorized document and returns status only', async () => {
  const target = { peerId: 'e'.repeat(64), messageId: 'd'.repeat(64) };
  const requests = [];
  const notifications = [];
  let validDocument = true;
  const setup = fixture(undefined, undefined, undefined, {
    capture(sender) {
      assert.equal(sender, setup.event);
      if (!validDocument) throw new Error('Locked session');
      return {
        confirm: () => validDocument,
        notify: status => notifications.push(status),
      };
    },
    async save(input, requireDocument) {
      assert.equal(requireDocument(), true);
      requests.push(input);
      if (requests.length === 2) validDocument = false;
      return { status: 'saved', path: 'internal destination', manifest: 'private data' };
    },
  });
  for (const args of [[], [null], [target, 'argument'], [{ ...target, path: 'renderer change' }],
    [{ ...target, messageId: 'unverified' }], [Object.create(target)]]) {
    assert.deepEqual(await setup.saveAttachment(...args), { status: 'unavailable' });
  }
  assert.deepEqual(requests, []);
  assert.deepEqual(await setup.saveAttachment(target), { status: 'saved' });
  assert.deepEqual(await setup.saveAttachment(target), { status: 'locked' });
  assert.deepEqual(await setup.saveAttachment(target), { status: 'locked' });
  assert.deepEqual(requests, [target, target]);
  assert.deepEqual(notifications, ['saved'], 'notification receives only the generic status in the live document');
  setup.event.allowed = false;
  await assert.rejects(setup.saveAttachment(target), setup.denied);
});

test('outgoing attachment IPC uses only current peer and token and exposes only its final status', async () => {
  const target = { peerId: 'e'.repeat(64), token: 'c'.repeat(32) };
  const calls = [];
  let active = true;
  const setup = fixture(undefined, undefined, undefined, {
    capture: () => ({ confirm: () => active }),
    async queue(input, confirm) {
      assert.deepEqual(input, target);
      assert.equal(confirm(), true);
      calls.push(input);
      if (calls.length === 2) active = false;
      return { status: 'queued', sourcePath: 'private native file', messageId: 'protected metadata' };
    },
  });
  for (const args of [[], [target, null], [{ ...target, sourcePath: 'renderer path' }],
    [{ ...target, token: 'c'.repeat(64) }], [{ ...target, peerId: 'bad' }]]) {
    assert.deepEqual(await setup.queueAttachment(...args), { status: 'unavailable' });
  }
  assert.deepEqual(calls, []);
  assert.deepEqual(await setup.queueAttachment(target), { status: 'queued' });
  assert.deepEqual(await setup.queueAttachment(target), { status: 'locked' });
  setup.event.allowed = false;
  await assert.rejects(setup.queueAttachment(target), setup.denied);
  assert.deepEqual(calls, [target, target]);
});

test('attachment download IPC accepts only current document and exact history IDs', async () => {
  const target = { peerId: 'e'.repeat(64), messageId: 'd'.repeat(64) };
  let current = true;
  let calls = 0;
  const setup = fixture(undefined, undefined, undefined, {
    capture: () => ({ confirm: () => current, notify: () => assert.fail('download selection uses inline status') }),
    async requestDownload(input, confirm) {
      assert.deepEqual(input, target);
      assert.equal(confirm(), true);
      if (++calls === 2) current = false;
      return { status: 'expired', reference: 'protected-only' };
    },
  });
  assert.deepEqual(await setup.requestDownload({ ...target, route: 'renderer-supplied' }), { status: 'unavailable' });
  assert.deepEqual(await setup.requestDownload(target, null), { status: 'unavailable' });
  assert.deepEqual(await setup.requestDownload(target), { status: 'expired' });
  assert.deepEqual(await setup.requestDownload(target), { status: 'locked' });
  setup.event.allowed = false;
  await assert.rejects(setup.requestDownload(target), setup.denied);
  assert.equal(calls, 2);
});

test('attachment retry IPC accepts the exact peer, message and token and keeps feedback in the live renderer', async () => {
  const target = { peerId: 'e'.repeat(64), messageId: 'b'.repeat(64), token: 'c'.repeat(32) };
  const calls = [];
  let documentCurrent = true;
  const setup = fixture(undefined, undefined, undefined, {
    capture: () => ({ confirm: () => documentCurrent, notify: () => assert.fail('retry must not open native feedback') }),
    async retry(input, confirm) {
      assert.deepEqual(input, target);
      assert.equal(confirm(), true);
      calls.push(input);
      if (calls.length === 2) documentCurrent = false;
      return { status: 'queued', path: 'private media path', authorization: 'protected metadata' };
    },
  });
  for (const args of [[], [target, null], [{ ...target, sourcePath: 'renderer path' }],
    [{ ...target, token: 'c'.repeat(64) }], [{ ...target, messageId: 'not an id' }],
    [{ peerId: target.peerId, token: target.token }]]) {
    assert.deepEqual(await setup.retryAttachment(...args), { status: 'unavailable' });
  }
  assert.deepEqual(calls, []);
  assert.deepEqual(await setup.retryAttachment(target), { status: 'queued' });
  assert.deepEqual(await setup.retryAttachment(target), { status: 'locked' });
  setup.event.allowed = false;
  await assert.rejects(setup.retryAttachment(target), setup.denied);
  assert.deepEqual(calls, [target, target]);
});

test('attachment preview IPC accepts only exact address fields and suppresses stale or unsupported bytes', async () => {
  const target = { peerId: 'e'.repeat(64), messageId: 'd'.repeat(64) };
  const outgoing = { ...target, direction: 'outgoing' };
  const calls = [];
  const produced = [];
  let foreground = true;
  let currentDocument = true;
  const setup = fixture(undefined, () => foreground, undefined, {
    capture: () => ({ confirm: () => currentDocument, notify: () => assert.fail('preview is inline') }),
    async preview(input, confirm) {
      assert.deepEqual(input, calls.length === 0 ? outgoing : target);
      assert.equal(confirm(), true);
      calls.push(input);
      const call = calls.length;
      const bytes = (call === 5 ? new Uint8Array(16 * 1024 * 1024 + 1).fill(9) : Uint8Array.of(7, 8, 9)).buffer;
      produced.push(bytes);
      if (call === 2) foreground = false;
      if (call === 3) currentDocument = false;
      return { status: 'ready', mediaType: call === 4 ? 'image/gif' : 'image/jpeg', bytes, path: 'private locator' };
    },
  });
  for (const args of [[], [target, null], [{ ...target, token: 'extra' }], [{ ...target, messageId: 'not-addressed' }],
    [{ ...outgoing, path: 'renderer source' }], [{ ...target, direction: undefined }], [{ ...target, direction: 'incoming' }],
    [{ ...target, direction: { kind: 'outgoing' } }]]) {
    assert.deepEqual(await setup.previewAttachment(...args), { status: 'unavailable' });
  }
  assert.deepEqual(calls, []);
  assert.deepEqual(await setup.previewAttachment(outgoing),
    { status: 'ready', mediaType: 'image/jpeg', bytes: produced[0] });
  assert.deepEqual(await setup.previewAttachment(target), { status: 'locked' });
  foreground = true;
  assert.deepEqual(await setup.previewAttachment(target), { status: 'locked' });
  currentDocument = true;
  assert.deepEqual(await setup.previewAttachment(target), { status: 'unavailable' });
  assert.deepEqual(await setup.previewAttachment(target), { status: 'unavailable' });
  assert.ok(produced.slice(1).every(bytes => new Uint8Array(bytes).every(byte => byte === 0)));
  setup.event.allowed = false;
  await assert.rejects(setup.previewAttachment(target), setup.denied);
  assert.equal(calls.length, 5);
});

test('ordinary video preview IPC forwards typed bytes and wipes stale or oversized responses', async () => {
  const target = { peerId: 'e'.repeat(64), messageId: 'd'.repeat(64) };
  let live = true;
  const oversized = new Uint8Array(50 * 1024 * 1024 + 1);
  oversized[0] = 8;
  oversized[oversized.length - 1] = 9;
  const stale = Uint8Array.of(7);
  const video = Uint8Array.of(6);
  const replies = [video, oversized, stale];
  const setup = fixture(undefined, () => live, undefined, {
    capture: () => ({ confirm: () => live }),
    async preview(input) {
      assert.deepEqual(input, target);
      const source = replies.shift();
      if (source === stale) live = false;
      return { status: 'ready', kind: 'video', mediaType: 'video/webm', bytes: source.buffer, path: 'private locator' };
    },
  });
  assert.deepEqual(await setup.previewAttachment(target), {
    status: 'ready', kind: 'video', mediaType: 'video/webm', bytes: video.buffer,
  });
  assert.deepEqual(await setup.previewAttachment(target), { status: 'unavailable' });
  assert.equal(oversized[0], 0);
  assert.equal(oversized[oversized.length - 1], 0);
  assert.deepEqual(await setup.previewAttachment(target), { status: 'locked' });
  assert.deepEqual(stale, Uint8Array.of(0));
});

test('attachment thumbnail IPC accepts only literal true and bounded PNG or validated JPEG bytes', async () => {
  const target = { peerId: 'e'.repeat(64), messageId: 'd'.repeat(64), thumbnail: true };
  const responses = [
    { mediaType: 'image/jpeg', bytes: Uint8Array.of(1).buffer },
    { mediaType: 'image/png', bytes: new Uint8Array(384 * 1024 + 1).fill(2).buffer },
    { mediaType: 'image/png', bytes: Uint8Array.of(3).buffer },
    { mediaType: 'image/jpeg', bytes: Uint8Array.from(jpeg).buffer },
  ];
  let calls = 0;
  const setup = fixture(undefined, undefined, undefined, {
    capture: () => ({ confirm: () => true }),
    async preview(input) {
      assert.deepEqual(input, target);
      return { status: 'ready', ...responses[calls++] };
    },
  });
  for (const thumbnail of [false, undefined, 'true', 1]) {
    assert.deepEqual(await setup.previewAttachment({ ...target, thumbnail }), { status: 'unavailable' });
  }
  assert.deepEqual(await setup.previewAttachment({ ...target, width: 800 }), { status: 'unavailable' });
  assert.equal(calls, 0);
  assert.deepEqual(await setup.previewAttachment(target), { status: 'unavailable' });
  assert.deepEqual(await setup.previewAttachment(target), { status: 'unavailable' });
  assert.ok(responses.slice(0, 2).every(value => new Uint8Array(value.bytes).every(byte => byte === 0)));
  assert.deepEqual(await setup.previewAttachment(target), { status: 'ready', ...responses[2] });
  assert.deepEqual(await setup.previewAttachment(target), { status: 'ready', ...responses[3] });
});

test('blocked directory and relationship IPC authorize one argument and fence replies after revocation', async () => {
  let allowed = true;
  const setup = fixture(async () => page, () => allowed);
  const scope = { peerId: request.peerId };
  const change = { ...scope, action: 'block', token: 'a'.repeat(32) };
  assert.deepEqual(await setup.getRelationship(), { status: 'invalid-request' });
  assert.deepEqual(await setup.changeRelationship(change, null), { status: 'invalid-request' });
  assert.deepEqual(await setup.blocked({ cursor: null }),
    { status: 'ready', rows: [scope], nextCursor: null });
  assert.deepEqual(await setup.getRelationship(scope), { status: 'ready', relationship: 'friends', token: change.token });
  allowed = false;
  assert.deepEqual(await setup.changeRelationship(change), { status: 'locked' });
  assert.deepEqual(await setup.getRelationship(scope), { status: 'locked' });
  assert.deepEqual(await setup.blocked({ cursor: null }), { status: 'locked' });
  assert.deepEqual(setup.relationships, [['get', scope], ['change', change], ['get', scope]]);
  setup.event.allowed = false;
  await assert.rejects(setup.changeRelationship(change), setup.denied);
});

test('the history handler forwards only its single request after authorizing the invoker', async () => {
  const { invoke, reads, checks } = fixture();
  assert.deepEqual(await invoke(request), page);
  assert.deepEqual(reads, [[request]]);
  assert.deepEqual(checks, [true, true]);
});

test('local first-contact cancellation IPC accepts one exact request and fences a lock race', async () => {
  let allowed = true;
  const setup = fixture(async () => page, () => allowed);
  const action = { peerId: request.peerId, token: 'e'.repeat(32) };
  assert.deepEqual(await setup.cancelLocalRequest(action, null), { status: 'invalid-request' });
  assert.deepEqual(await setup.cancelLocalRequest(action), { status: 'cancelled' });
  assert.deepEqual(setup.directories.filter(row => row[0] === 'cancel-local-request'), [['cancel-local-request', action]]);
  allowed = false;
  assert.deepEqual(await setup.cancelLocalRequest(action), { status: 'locked' });
  setup.event.allowed = false;
  await assert.rejects(setup.cancelLocalRequest(action), setup.denied);
});

test('gallery IPC only accepts action-specific handles and returns public selection metadata after authorization', async t => {
  const audience = { peerId: 'd'.repeat(64), token: 'e'.repeat(32) };
  const draftToken = 'a'.repeat(32), attachmentId = 'c'.repeat(64);
  const source = { attachmentId, name: 'photo.png', bytes: 12, mediaType: 'image/png' };
  const document = { current: true, confirm: () => document.current, foreground: () => true };
  const galleryAction = t.mock.fn(async (action, request, captured) => {
    assert.equal(captured, document);
    if (action === 'send') {
      assert.deepEqual(request, { ...audience, draftToken, caption: 'A photo' });
      return { status: 'queued', nativePath: 'not renderer data' };
    }
    if (action === 'close') {
      assert.deepEqual(request, audience);
      return { status: 'cancelled', nativePath: 'not renderer data' };
    }
    if (action === 'paste') {
      assert.deepEqual(request.files, [{ name: 'doc.txt', bytes: Uint8Array.of(1, 2, 3) }]);
      return { status: 'selected', token: draftToken, single: true,
        attachments: [{ ...source, name: 'doc.txt', bytes: 3, mediaType: 'application/octet-stream', nativePath: 'private' }] };
    }
    return { status: 'selected', token: draftToken, attachments: [{ ...source, nativePath: 'private' }] };
  });
  assert.equal(fixture().gallery('get', audience), undefined);
  const setup = fixture(undefined, undefined, undefined, { captureGallery: () => document, galleryAction });
  for (const [action, ...args] of [
    ['get', { ...audience, draftToken }], ['select', { ...audience, paths: ['C:/private.png'] }],
    ['paste', { ...audience, files: [{ name: 'doc.txt', bytes: Uint8Array.of(1), path: 'C:/private' }] }],
    ['select', audience, { draftToken }], ['remove', { ...audience, draftToken, attachmentId: 'source path' }],
    ['cancel', audience], ['close', { ...audience, draftToken }], ['close', audience, 1],
    ['send', { ...audience, draftToken, caption: 'x'.repeat(2200) }],
    ['send', { ...audience, draftToken, caption: 'A photo', profileId: 'f'.repeat(64) }],
  ]) assert.deepEqual(await setup.gallery(action, ...args), { status: 'unavailable' }, action);
  assert.equal(galleryAction.mock.callCount(), 0);

  const selected = { status: 'selected', draftToken, attachments: [source] };
  assert.deepEqual(await setup.gallery('select', audience), selected);
  const pasted = Uint8Array.of(1, 2, 3);
  assert.deepEqual(await setup.gallery('paste', { ...audience, files: [{ name: 'doc.txt', bytes: pasted }] }),
    { status: 'selected', draftToken, single: true, attachments: [{ ...source, name: 'doc.txt', bytes: 3, mediaType: 'application/octet-stream' }] });
  assert.deepEqual(pasted, new Uint8Array(3));
  assert.deepEqual(await setup.gallery('get', audience), selected);
  assert.deepEqual(await setup.gallery('remove', { ...audience, draftToken, attachmentId }), selected);
  assert.deepEqual(await setup.gallery('send', { ...audience, draftToken, caption: 'A photo' }), { status: 'queued' });
  assert.deepEqual(await setup.gallery('close', audience), { status: 'cancelled' });
  galleryAction.mock.mockImplementationOnce(async () => { document.current = false; return selected; });
  assert.deepEqual(await setup.gallery('get', audience), { status: 'locked' });
  setup.event.allowed = false;
  await assert.rejects(setup.gallery('get', audience), setup.denied);
});

test('only the internal own-device Relay scope gets revocable delivery and the same open-store identity', async t => {
  const profileId = 'c'.repeat(64), deviceId = 'd'.repeat(64);
  const readDevice = async () => ({ profileId, deviceId });
  const rawTransaction = Object.freeze({ testValue: 'protected state' });
  let commits = 0;
  const rawStore = {
    async transaction(work, beforeCommit) {
      const result = await work(rawTransaction);
      beforeCommit?.();
      commits++;
      return result;
    },
    delivery(bind) {
      return { transaction: (work, beforeCommit) => this.transaction(tx => work(bind(tx)), beforeCommit) };
    },
    close() {},
  };
  const openStore = t.mock.fn(async () => rawStore);
  const service = createFriendsHistoryService({ readIdentity: async () => ({ profileId }), mayRead: () => true, openStore });
  t.after(() => service.close());

  const readIdentity = ({ storage }) => storeIdentity.friendsProtectedStoreIdentity(storage);
  const audit = await service.withRelaySelectionAccess(readDevice, scope => {
    assert.equal(scope.storage.delivery, undefined);
    return readIdentity(scope);
  });
  assert.notEqual(audit, rawStore);
  assert.deepEqual(Reflect.ownKeys(audit), []);
  assert.ok(Object.isFrozen(audit));

  const first = await service.withOwnDeviceRelayAccess(readDevice, async scope => {
    assert.equal(scope.profileId, profileId);
    assert.equal(scope.localDeviceId, deviceId);
    assert.ok(scope.requireCurrent());
    assert.notEqual(scope.storage, rawStore);
    const delivery = scope.storage.delivery(tx => ({ read: () => tx.testValue }));
    assert.equal(await delivery.transaction(tx => tx.read()), 'protected state');
    return readIdentity(scope);
  });
  assert.equal(first, audit);
  assert.equal(await service.withOwnDeviceRelayAccess(readDevice, readIdentity), first);
  assert.equal(openStore.mock.callCount(), 1);
  assert.equal(commits, 1);

  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const pending = service.withOwnDeviceRelayAccess(readDevice, async scope => {
    const delivery = scope.storage.delivery(tx => ({ read: () => tx.testValue }));
    await assert.rejects(delivery.transaction(async tx => {
      assert.equal(tx.read(), 'protected state');
      entered.resolve();
      await release.promise;
    }), { status: 'locked' });
    assert.equal(scope.requireCurrent(), false);
    assert.throws(() => scope.storage.delivery(() => assert.fail('must not bind after revocation')), { status: 'locked' });
  });
  await entered.promise;
  const invalidation = service.invalidate();
  release.resolve();
  await pending;
  await invalidation;
  assert.equal(commits, 1, 'a retired scope cannot commit its pending delivery transaction');
  assert.notEqual(await service.withOwnDeviceRelayAccess(readDevice, readIdentity), first);
});

test('Relay candidate IPC keeps listing offline and bounds explicit checks to a current document and one exact peer', async t => {
  const peerId = 'c'.repeat(64);
  const at = 1_800_000_000_000;
  const route = { origin: 'https://candidate.pawtalk.net', relayId: '4'.repeat(64),
    generationId: '5'.repeat(64), tlsFingerprint: '6'.repeat(64) };
  const candidate = { status: 'pending-compatibility', route, revision: 1, expiresAtMs: at + 1000 };
  const localDevice = 'a'.repeat(64), peerDevice = 'b'.repeat(64);
  const proof = 'private fixture proof';
  let document = 0;
  let probeCompletion, probeEntered;
  const list = t.mock.fn(async () => [
    { deviceId: localDevice, peerDeviceId: peerDevice, proof, candidate: { ...candidate, grantId: 'private fixture grant' } },
    { deviceId: localDevice, peerDeviceId: peerDevice, candidate: { ...candidate, status: 'pending-admission' } },
  ]);
  const probe = t.mock.fn(async ({ requireCurrent }) => {
    assert.equal(requireCurrent(), true);
    probeEntered?.();
    await probeCompletion;
    return { ...candidate, status: 'ready-to-confirm', proof: 'private fixture proof' };
  });
  const service = createFriendsHistoryService({ readIdentity: async () => ({ profileId: 'd'.repeat(64) }),
    mayRead: () => true, now: () => at, openStore: async () => ({ close() {} }),
    messaging: { relayCandidates: { list, check: probe },
      get inbox() { assert.fail('a candidate action must not try to start the inbox worker'); } } });
  t.after(() => service.close());
  const setup = fixture(undefined, undefined, undefined, {
    ...service, capture() {
      const current = document;
      return { confirm: () => document === current };
    },
  });
  assert.deepEqual(await setup.listRelayCandidates({ peerId, route }), { status: 'invalid-request' });
  assert.deepEqual(await setup.checkRelayCandidate({ peerId, token: 'bad' }), { status: 'invalid-request' });
  const options = await setup.listRelayCandidates({ peerId });
  assert.equal(options.status, 'ready');
  assert.deepEqual(options.items.map(({ token, ...value }) => {
    assert.match(token, /^[a-f0-9]{32}$/);
    return value;
  }), [candidate, { ...candidate, status: 'pending-admission' }]);
  assert.equal(probe.mock.callCount(), 0);
  const request = { peerId, token: options.items[0].token };
  assert.deepEqual(await setup.checkRelayCandidate({ ...request, peerId: 'e'.repeat(64) }), { status: 'unavailable' });
  assert.deepEqual(await setup.checkRelayCandidate({ peerId, token: options.items[1].token }), { status: 'unavailable' });
  assert.deepEqual(await setup.checkRelayCandidate(request), { status: 'ready', candidate: { ...candidate, status: 'ready-to-confirm' } });
  assert.equal(probe.mock.calls[0].arguments[0].deviceId, localDevice);
  assert.equal(probe.mock.calls[0].arguments[0].peerDeviceId, peerDevice);
  assert.deepEqual(probe.mock.calls[0].arguments[0].expected, { ...candidate, proof });
  assert.deepEqual(await setup.checkRelayCandidate(request), { status: 'unavailable' });

  const fresh = async () => ({ peerId, token: (await setup.listRelayCandidates({ peerId })).items[0].token });
  const obsolete = await fresh();
  document++;
  assert.deepEqual(await setup.checkRelayCandidate(obsolete), { status: 'unavailable' });
  const waiting = Promise.withResolvers();
  const entered = Promise.withResolvers();
  probeCompletion = waiting.promise;
  probeEntered = entered.resolve;
  const inFlight = setup.checkRelayCandidate(await fresh());
  await entered.promise;
  document++;
  waiting.resolve();
  assert.deepEqual(await inFlight, { status: 'locked' });
  setup.event.allowed = false;
  await assert.rejects(setup.listRelayCandidates({ peerId }), setup.denied);
});

test('Relay candidate approval retains its private exact binding across a native prompt', async t => {
  const profileId = 'a'.repeat(64), peerId = 'b'.repeat(64);
  const localDevice = 'c'.repeat(64), peerDeviceId = 'd'.repeat(64);
  const at = 1_800_000_000_000;
  const route = { origin: 'https://candidate.pawtalk.net', relayId: '4'.repeat(64),
    generationId: '5'.repeat(64), tlsFingerprint: '6'.repeat(64) };
  const candidate = { status: 'ready-to-confirm', route, revision: 1, expiresAtMs: at + 1000, canConfirm: true };
  const proof = 'private fixture proof';
  let document = 0;
  let proceed;
  const approve = t.mock.fn(async scope => {
    assert.equal(scope.requireCurrent(), true);
    assert.equal(scope.profileId, profileId);
    assert.equal(scope.deviceId, localDevice);
    assert.equal(scope.peerDeviceId, peerDeviceId);
    assert.deepEqual(scope.expected, { ...candidate, proof });
    return { status: 'awaiting-peer-confirmation', route, revision: 1, expiresAtMs: at + 1000, proof };
  });
  const service = createFriendsHistoryService({ readIdentity: async () => ({ profileId }),
    mayRead: () => true, now: () => at, openStore: async () => ({ close() {} }),
    messaging: { outbox: { getDeviceId: async () => localDevice },
      relayCandidates: { list: async () => [{ candidate, proof, deviceId: localDevice, peerDeviceId }], check: async () => null,
        prepareApproval: async () => ({ route, revision: 1, proof: currentProof, peerDeviceId }), approve } } });
  let currentProof = proof;
  t.after(() => service.close());
  const setup = fixture(undefined, undefined, undefined, {
    ...service, capture() {
      const current = document;
      return { confirm: () => document === current };
    },
    showCandidatePrompt: async displayed => {
      assert.deepEqual(displayed, { peerId, route });
      return proceed();
    },
  });
  const next = async () => ({ peerId, token: (await setup.listRelayCandidates({ peerId })).items[0].token });
  assert.deepEqual(await setup.confirmRelayCandidate(1), { status: 'invalid-request' });
  assert.deepEqual(await setup.confirmRelayCandidate({ ...await next(), proof }), { status: 'invalid-request' });
  proceed = () => false;
  const cancelled = await next();
  assert.deepEqual(await setup.confirmRelayCandidate(cancelled), { status: 'cancelled' });
  assert.deepEqual(await setup.confirmRelayCandidate(cancelled), { status: 'unavailable' });
  currentProof = 'substitute with the same displayed tuple';
  assert.deepEqual(await setup.confirmRelayCandidate(await next()), { status: 'unavailable' });
  currentProof = proof;
  proceed = () => { document++; return true; };
  assert.deepEqual(await setup.confirmRelayCandidate(await next()), { status: 'locked' });
  assert.equal(approve.mock.callCount(), 0);

  const dialog = Promise.withResolvers();
  const entering = Promise.withResolvers();
  proceed = () => { entering.resolve(); return dialog.promise; };
  const selected = await next();
  const result = setup.confirmRelayCandidate(selected);
  await entering.promise;
  assert.deepEqual(await setup.confirmRelayCandidate(selected), { status: 'unavailable' });
  dialog.resolve(true);
  assert.deepEqual(await result, { status: 'ready',
    candidate: { status: 'awaiting-peer-confirmation', route, revision: 1, expiresAtMs: at + 1000 } });
  assert.equal(approve.mock.callCount(), 1);
});

test('search IPC accepts one request and guards its ready snippet results', async () => {
  let allowed = true;
  const { search, searches, checks } = fixture(async () => page, () => allowed);
  const input = { peerId: null, query: 'private', cursor: null };
  assert.deepEqual(await search(), { status: 'invalid-request' });
  assert.deepEqual(await search(input, undefined), { status: 'invalid-request' });
  assert.equal((await search(input)).items[0].peerId, request.peerId);
  allowed = false;
  assert.deepEqual(await search(input), { status: 'locked' });
  assert.deepEqual(searches, [[input], [input]]);
  assert.deepEqual(checks, Array(6).fill(true));
});

test('local removal IPC accepts one request and guards completion against foreground revocation', async () => {
  let allowed = true;
  const { remove, removals, checks } = fixture(async () => page, () => allowed);
  const input = { peerId: request.peerId, messageId: page.items[0].messageId };
  assert.deepEqual(await remove(), { status: 'invalid-request' });
  assert.deepEqual(await remove(input, undefined), { status: 'invalid-request' });
  assert.deepEqual(await remove(input), { status: 'removed' });
  allowed = false;
  assert.deepEqual(await remove(input), { status: 'locked' });
  assert.deepEqual(removals, [[input], [input]]);
  assert.deepEqual(checks, Array(6).fill(true));
});

test('local clearing IPC accepts one request and guards completion against foreground revocation', async () => {
  let allowed = true;
  const { clear, clears, checks } = fixture(async () => page, () => allowed);
  const input = { peerId: request.peerId };
  assert.deepEqual(await clear(), { status: 'invalid-request' });
  assert.deepEqual(await clear(input, undefined), { status: 'invalid-request' });
  assert.deepEqual(await clear(input), { status: 'cleared' });
  allowed = false;
  assert.deepEqual(await clear(input), { status: 'locked' });
  assert.deepEqual(clears, [[input], [input]]);
  assert.deepEqual(checks, Array(6).fill(true));
});

test('bookmark IPC separates exact set and list requests and fences replies after revocation', async () => {
  let allowed = true;
  const { setBookmark, listBookmarks, bookmarks } = fixture(async () => page, () => allowed);
  const update = { peerId: request.peerId, messageId: page.items[0].messageId, bookmarked: true };
  assert.deepEqual(await setBookmark(), { status: 'invalid-request' });
  assert.deepEqual(await listBookmarks(request, undefined), { status: 'invalid-request' });
  assert.deepEqual(await setBookmark(update), { status: 'updated', bookmarked: true });
  assert.equal((await listBookmarks(request)).items[0].bookmarked, true);
  allowed = false;
  assert.deepEqual(await listBookmarks(request), { status: 'locked' });
  assert.deepEqual(bookmarks, [['set', update], ['list', request], ['list', request]]);
});

test('Friends link preview IPC releases only the draft text while the same document is active', async () => {
  let active = true;
  const href = 'https://example.test/article';
  const input = { peerId: request.peerId, token: 'b'.repeat(32), text: href, href };
  let invoked = 0;
  const setup = fixture(undefined, () => active, undefined, {
    capture: () => ({ confirm: () => active }),
    async prepareLinkPreview(received, live) {
      assert.deepEqual(received, input);
      assert.equal(live(), true);
      if (++invoked === 2) active = false;
      return { status: 'ready', text: 'preview', href, title: 'private metadata', ignored: 'unknown field' };
    },
  });
  assert.deepEqual(await setup.prepareLinkPreview(), { status: 'unavailable' });
  assert.deepEqual(await setup.prepareLinkPreview(input), { status: 'ready', text: 'preview' });
  assert.deepEqual(await setup.prepareLinkPreview(input), { status: 'locked' });
  setup.event.allowed = false;
  await assert.rejects(() => setup.prepareLinkPreview(input), setup.denied);
  assert.equal(invoked, 2);
});

test('voice queue IPC rejects paths and oversize inputs, and revokes late responses', async () => {
  let live = true;
  let calls = 0;
  const setup = fixture(async () => page, () => live, undefined, {
    capture: () => ({ confirm: () => live }),
    async queueVoice(input, confirm) {
      calls++;
      assert.equal(confirm(), true);
      assert.deepEqual(input.bytes, Uint8Array.of(9));
      live = false;
      return { status: 'queued' };
    },
  });
  const input = { peerId: request.peerId, token: 'b'.repeat(32), mediaType: 'audio/webm', bytes: Uint8Array.of(9) };
  assert.deepEqual(await setup.queueVoice({ ...input, path: 'example' }), { status: 'unavailable' });
  assert.deepEqual(await setup.queueVoice({ ...input, bytes: new Uint8Array(1_900_001) }), { status: 'unavailable' });
  assert.deepEqual(await setup.queueVoice({ ...input, bytes: new Uint8Array(1_900_001).subarray(1, 2) }), { status: 'unavailable' });
  assert.deepEqual(await setup.queueVoice(input), { status: 'locked' });
  assert.equal(calls, 1);
  assert.deepEqual(input.bytes, Uint8Array.of(0));
});

test('notification preference IPC accepts one request and fences both get and set replies', async () => {
  let allowed = true;
  const { getNotificationPreferences, setNotificationPreferences, notificationRequests } = fixture(async () => page, () => allowed);
  const read = { peerId: null };
  const update = { peerId: request.peerId, mode: 'off', preview: 'inherit', mute: 'keep' };
  assert.deepEqual(await getNotificationPreferences(), { status: 'invalid-request' });
  assert.deepEqual(await setNotificationPreferences(update, undefined), { status: 'invalid-request' });
  assert.equal((await getNotificationPreferences(read)).status, 'ready');
  assert.equal((await setNotificationPreferences(update)).status, 'updated');
  allowed = false;
  assert.deepEqual(await getNotificationPreferences(read), { status: 'locked' });
  assert.deepEqual(await setNotificationPreferences(update), { status: 'locked' });
  assert.deepEqual(notificationRequests, [['get', read], ['set', update], ['get', read], ['set', update]]);
});

test('read receipt preference IPC fences protected settings and requires one request', async () => {
  let current = true;
  const { getReceiptPreferences, setReceiptPreferences } = fixture(async () => page, () => current);
  const read = { peerId: null };
  const write = { peerId: request.peerId, mode: 'off' };
  assert.deepEqual(await getReceiptPreferences(), { status: 'invalid-request' });
  assert.deepEqual(await setReceiptPreferences(write, undefined), { status: 'invalid-request' });
  assert.deepEqual(await getReceiptPreferences(read), { status: 'ready', mode: 'on', effective: true });
  assert.deepEqual(await setReceiptPreferences(write), { status: 'updated', mode: 'off', effective: false });
  current = false;
  assert.deepEqual(await getReceiptPreferences(read), { status: 'locked' });
  assert.deepEqual(await setReceiptPreferences(write), { status: 'locked' });
});

test('conversation actions use the Main document lease and suppress revoked results', async () => {
  const selection = { peerId: request.peerId, messageId: 'b'.repeat(64), token: 'c'.repeat(32) };
  for (const [action, method, input] of [
    ['friends-conversation-retry-text', 'retryText', selection],
    [restoreDraftChannel, 'restorePendingTextDraft', { ...selection, draftToken: 'd'.repeat(32) }],
    ['friends-conversation-mutate-text', 'mutateText', { ...selection, action: 'edit', text: 'synthetic change' }],
    ['friends-conversation-set-pin', 'setSharedPin', { ...selection, direction: 'incoming', pinned: true }],
    ['friends-conversation-read-pins', 'readSharedPins', { peerId: selection.peerId, token: selection.token, messages: [] }],
    ['friends-conversation-list-pins', 'listSharedPins', { peerId: selection.peerId, token: selection.token, cursor: null }],
  ]) {
    let documentCurrent = false;
    let historyCurrent = true;
    let live;
    let blocked;
    const result = { status: 'ready', payload: 'synthetic protected result' };
    const { event, denied, conversationAction } = fixture(undefined, () => historyCurrent, undefined, {
      capture: () => ({ confirm: () => documentCurrent, notify: () => assert.fail('conversation actions use inline status') }),
      [method](received, guard) {
        assert.equal(received, input);
        assert.equal(guard(), true);
        live = guard;
        return blocked?.promise ?? result;
      },
    });
    assert.deepEqual(await conversationAction(action, input, undefined), { status: 'invalid-request' });
    event.allowed = false;
    await assert.rejects(conversationAction(action, input), error => error === denied);
    event.allowed = true;
    assert.deepEqual(await conversationAction(action, input), { status: 'locked' });
    assert.equal(live, undefined);
    documentCurrent = true;
    assert.deepEqual(await conversationAction(action, input), result);
    for (const revoke of [() => { historyCurrent = false; }, () => { documentCurrent = false; }]) {
      historyCurrent = true;
      documentCurrent = true;
      blocked = Promise.withResolvers();
      const pending = conversationAction(action, input);
      revoke();
      assert.equal(live(), false);
      blocked.resolve(result);
      assert.deepEqual(await pending, { status: 'locked' });
    }
  }
});

test('missing or extra history arguments never reach the private history service', async () => {
  const { invoke, reads } = fixture();
  const invalid = { status: 'invalid-request' };
  assert.deepEqual(await invoke(), invalid);
  assert.deepEqual(await invoke(request, { profileId: 'c'.repeat(64) }), invalid);
  assert.deepEqual(await invoke(request, undefined), invalid);
  assert.deepEqual(reads, []);
});

test('an unauthorized sender cannot start a history read', async () => {
  const { event, invoke, reads, checks, denied } = fixture();
  event.allowed = false;
  await assert.rejects(invoke(request), error => error === denied);
  assert.deepEqual(reads, []);
  assert.deepEqual(checks, [false]);
});

test('a sender losing authority during the await cannot receive the already loaded history', { timeout: 3000 }, async () => {
  const entered = Promise.withResolvers();
  const loaded = Promise.withResolvers();
  const { event, invoke, reads, checks, denied } = fixture(() => {
    entered.resolve();
    return loaded.promise;
  });
  const pending = invoke(request);
  const rejection = assert.rejects(pending, error => error === denied);
  await entered.promise;
  assert.deepEqual(reads, [[request]]);
  assert.deepEqual(checks, [true]);
  event.allowed = false;
  loaded.resolve(page);
  await rejection;
  assert.deepEqual(reads, [[request]]);
  assert.deepEqual(checks, [true, false]);
});

test('a revoked epoch with the same authorized frame cannot receive a ready page', async () => {
  const { invoke, checks } = fixture(async () => page, () => false);
  assert.deepEqual(await invoke(request), { status: 'locked' });
  assert.deepEqual(checks, [true, true]);
});


test('the conversation handler routes to list and checks authority before returning peers', async () => {
  const { invokeList, lists, reads, checks } = fixture(async () => page, () => false);
  const input = { cursor: null };
  assert.deepEqual(await invokeList(input, request), { status: 'invalid-request' });
  assert.deepEqual(lists, []);
  assert.deepEqual(await invokeList(input), { status: 'locked' });
  assert.deepEqual(lists, [[input]]);
  assert.deepEqual(reads, []);
  assert.deepEqual(checks, [true, true, true]);
});

test('storage setup accepts no renderer parameters and fences a revoked reply', async () => {
  const { initialize, starts, checks } = fixture(async () => page, () => false);
  assert.deepEqual(await initialize({ profileId: request.peerId }), { status: 'invalid-request' });
  assert.deepEqual(starts, []);
  assert.deepEqual(await initialize(), { status: 'locked' });
  assert.deepEqual(starts, [[]]);
  assert.deepEqual(checks, [true, true, true]);
});

test('directory IPC separates contacts from requests and shares the protected reply gate', async () => {
  const { contacts, requests, resolveRequest, directories, checks } = fixture(async () => page, () => false);
  const input = { cursor: null };
  assert.deepEqual(await contacts(input, request), { status: 'invalid-request' });
  assert.deepEqual(await contacts(input), { status: 'locked' });
  assert.deepEqual(await requests(input), { status: 'locked' });
  const decision = { peerId: request.peerId, token: 'a'.repeat(32), kind: 'accept' };
  assert.deepEqual(await resolveRequest(decision, undefined), { status: 'invalid-request' });
  assert.deepEqual(await resolveRequest(decision), { status: 'locked' });
  assert.deepEqual(directories, [['friends', input], ['requests', input], ['resolve-request', decision]]);
  assert.deepEqual(checks, Array(8).fill(true));
});

test('confirmed conversation IPC fences open and resume replies and rejects extra parameters', async () => {
  const { open, resume, conversations, checks } = fixture(async () => page, () => false);
  const invalid = { status: 'invalid-request' };
  assert.deepEqual(await open(), invalid);
  assert.deepEqual(await open(request, undefined), invalid);
  assert.deepEqual(await resume(request), invalid);
  assert.deepEqual(await open(request), { status: 'locked' });
  assert.deepEqual(await resume(), { status: 'locked' });
  assert.deepEqual(conversations, [['open', request], ['resume']]);
  assert.deepEqual(checks, Array(7).fill(true));
});

test('contact alias IPC checks one argument and suppresses the private alias after revocation', async () => {
  let allowed = true;
  const { setAlias, aliasRequests, checks } = fixture(async () => page, () => allowed);
  const input = { peerId: request.peerId, alias: 'Contact alias' };
  assert.deepEqual(await setAlias(), { status: 'invalid-request' });
  assert.deepEqual(await setAlias(input, undefined), { status: 'invalid-request' });
  assert.deepEqual(await setAlias(input), { status: 'updated', alias: input.alias });
  allowed = false;
  assert.deepEqual(await setAlias(input), { status: 'locked' });
  assert.deepEqual(aliasRequests, [[input], [input]]);
  assert.deepEqual(checks, Array(6).fill(true));
});

test('contact identity confirmation IPC fences the exact request and its reply', async () => {
  let allowed = true;
  const { setIdentityConfirmation, identityConfirmationRequests, checks } = fixture(async () => page, () => allowed);
  const input = { peerId: request.peerId, fingerprint: request.peerId };
  const mismatch = { ...input, fingerprint: '0'.repeat(64) };
  assert.deepEqual(await setIdentityConfirmation(input, undefined), { status: 'invalid-request' });
  assert.deepEqual(await setIdentityConfirmation(input), { status: 'updated', identityConfirmed: true });
  assert.deepEqual(await setIdentityConfirmation(mismatch), { status: 'mismatch' });
  allowed = false;
  assert.deepEqual(await setIdentityConfirmation(mismatch), { status: 'locked' });
  assert.deepEqual(identityConfirmationRequests, [[input], [mismatch], [mismatch]]);
  assert.deepEqual(checks, Array(7).fill(true));
});

test('contact favorite IPC authorizes the single request and suppresses the update result after revocation', async () => {
  let allowed = true;
  const { setFavorite, favoriteRequests, checks } = fixture(async () => page, () => allowed);
  const input = { peerId: request.peerId, favorite: false };
  assert.deepEqual(await setFavorite(), { status: 'invalid-request' });
  assert.deepEqual(await setFavorite(input, undefined), { status: 'invalid-request' });
  assert.deepEqual(await setFavorite(input), { status: 'updated', favorite: false });
  allowed = false;
  assert.deepEqual(await setFavorite(input), { status: 'locked' });
  assert.deepEqual(favoriteRequests, [[input], [input]]);
  assert.deepEqual(checks, Array(6).fill(true));
});

test('contact hidden IPC accepts one request and rechecks permission before revealing its result', async () => {
  let allowed = true;
  const { setHidden, hiddenRequests, checks } = fixture(async () => page, () => allowed);
  const input = { peerId: request.peerId, hidden: true };
  assert.deepEqual(await setHidden(), { status: 'invalid-request' });
  assert.deepEqual(await setHidden(input, undefined), { status: 'invalid-request' });
  assert.deepEqual(await setHidden(input), { status: 'updated', hidden: true });
  allowed = false;
  assert.deepEqual(await setHidden(input), { status: 'locked' });
  assert.deepEqual(hiddenRequests, [[input], [input]]);
  assert.deepEqual(checks, Array(6).fill(true));
});

test('mark read IPC accepts one opaque argument and fences the completed response', async () => {
  let allowed = true;
  const { mark, conversations, checks } = fixture(async () => page, () => allowed);
  const token = 'e'.repeat(32);
  assert.deepEqual(await mark(), { status: 'invalid-request' });
  assert.deepEqual(await mark(token, request), { status: 'invalid-request' });
  assert.deepEqual(await mark(token), { status: 'marked' });
  allowed = false;
  assert.deepEqual(await mark(token), { status: 'locked' });
  assert.deepEqual(conversations, [['mark', token], ['mark', token]]);
  assert.deepEqual(checks, Array(6).fill(true));
});

test('draft IPC accepts one guarded request and withholds a successful response after revocation', async () => {
  let allowed = true;
  const { saveDraft, conversations, checks } = fixture(async () => page, () => allowed);
  const input = { peerId: request.peerId, text: 'private draft fixture\n', token: 'a'.repeat(32) };
  assert.deepEqual(await saveDraft(), { status: 'invalid-request' });
  assert.deepEqual(await saveDraft(input, undefined), { status: 'invalid-request' });
  assert.deepEqual(await saveDraft(input), { status: 'saved' });
  allowed = false;
  assert.deepEqual(await saveDraft(input), { status: 'locked' });
  assert.deepEqual(conversations, [['draft', input], ['draft', input]]);
  assert.deepEqual(checks, Array(6).fill(true));
});

test('send IPC guards its invoker and does not reveal a staged identifier after revocation', async () => {
  let allowed = true;
  const { send, conversations, event, denied } = fixture(async () => page, () => allowed);
  const input = { peerId: request.peerId, text: 'private message', token: 'a'.repeat(32) };
  assert.deepEqual(await send(), { status: 'invalid-request' });
  assert.deepEqual(await send(input, undefined), { status: 'invalid-request' });
  event.allowed = false;
  await assert.rejects(send(input), denied);
  event.allowed = true;
  assert.deepEqual(await send(input), { status: 'queued', messageId: 'b'.repeat(64), sendToken: 'd'.repeat(32) });
  allowed = false;
  assert.deepEqual(await send(input), { status: 'locked' });
  assert.deepEqual(conversations, [['send', input], ['send', input]]);
});

test('only an accepted user mutation reports Paw activity to the protected Main source', async () => {
  let allowed = true, activity = 0;
  let actionCurrent;
  const setup = fixture(undefined, () => allowed, undefined, { onPawActivity(current) { activity++; actionCurrent = current; } });
  assert.equal((await setup.invoke(request)).status, 'ready');
  assert.equal(activity, 0);
  assert.equal((await setup.createInteractive({})).status, 'queued');
  assert.equal(activity, 1);
  assert.equal(actionCurrent(), true);
  allowed = false;
  assert.equal(actionCurrent(), false, 'deferred capture retains the original action guard');
  assert.equal((await setup.createInteractive({})).status, 'locked');
  assert.equal(activity, 1);
});

test('send IPC fences both settled-original and retry-ready responses after revocation', async () => {
  const input = { peerId: request.peerId, text: 'private message', token: 'a'.repeat(32) };
  for (const status of ['recovered', 'retry-ready']) {
    let allowed = true;
    const result = { status, sendToken: 'c'.repeat(32),
      ...(status === 'recovered' && { item: page.items[0], messageId: page.items[0].messageId }) };
    const { send } = fixture(async () => page, () => allowed, result);
    assert.deepEqual(await send(input), result);
    allowed = false;
    assert.deepEqual(await send(input), { status: 'locked' });
  }
});

test('interactive action IPC checks the invoker, exact arity and reply lease', async () => {
  let visible = true;
  const { interactive, event, denied, conversations } = fixture(undefined, () => visible);
  const input = { peerId: request.peerId, messageId: 'b'.repeat(64), token: 'a'.repeat(32),
    direction: 'incoming', action: { kind: 'vote', choiceId: null } };
  assert.deepEqual(await interactive(input, undefined), { status: 'invalid-request' });
  event.allowed = false;
  await assert.rejects(interactive(input), denied);
  event.allowed = true;
  assert.deepEqual(await interactive(input), { status: 'queued' });
  visible = false;
  assert.deepEqual(await interactive(input), { status: 'locked' });
  assert.deepEqual(conversations, [['interactive', input], ['interactive', input]]);
});

test('interactive creation IPC checks the invoker, exact arity and reply lease', async () => {
  let visible = true;
  const { createInteractive, event, denied, conversations } = fixture(undefined, () => visible);
  const input = { peerId: request.peerId, token: 'a'.repeat(32), operationId: 'b'.repeat(32),
    creation: { kind: 'checklist', title: 'Packing', items: ['Tent'] } };
  assert.deepEqual(await createInteractive(input, undefined), { status: 'invalid-request' });
  event.allowed = false;
  await assert.rejects(createInteractive(input), denied);
  event.allowed = true;
  assert.deepEqual(await createInteractive(input), { status: 'queued' });
  visible = false;
  assert.deepEqual(await createInteractive(input), { status: 'locked' });
  assert.deepEqual(conversations, [['create interactive', input], ['create interactive', input]]);
});

test('delivery status IPC authorizes the frame on entry and fences a revoked result', async () => {
  let allowed = true;
  const { delivery, conversations, event, denied } = fixture(async () => page, () => allowed);
  const messageId = 'b'.repeat(64);
  const input = { peerId: request.peerId, messageIds: [messageId], token: 'a'.repeat(32) };
  assert.deepEqual(await delivery(input, undefined), { status: 'invalid-request' });
  event.allowed = false;
  await assert.rejects(delivery(input), denied);
  event.allowed = true;
  assert.deepEqual(await delivery(input), { status: 'ready', items: [{ messageId, deliveryStatus: 'device-delivered' }] });
  allowed = false;
  assert.deepEqual(await delivery(input), { status: 'locked' });
  assert.deepEqual(conversations, [['delivery', input], ['delivery', input]]);
});


test('conversation updates IPC enforces arity, sender and foreground reply authority', async () => {
  let visible = true;
  const { updates, event, denied, conversations } = fixture(undefined, () => visible);
  const input = { peerId: request.peerId, token: '2'.repeat(32), cursor: '3'.repeat(32) };
  assert.deepEqual(await updates(input, undefined), { status: 'invalid-request' });
  event.allowed = false;
  await assert.rejects(updates(input), denied);
  event.allowed = true;
  assert.deepEqual(await updates(input), { status: 'ready', items: [], updateCursor: 'b'.repeat(32), hasMore: false });
  visible = false;
  assert.deepEqual(await updates(input), { status: 'locked' });
  assert.deepEqual(conversations, [['updates', input], ['updates', input]]);
});

test('alternate device IPC validates exact tokens and withholds replies from a replaced document', async t => {
  let current = true;
  const token = 'e'.repeat(32);
  const candidate = 'f'.repeat(32);
  const alternateList = t.mock.fn(async (input, confirm) => {
    assert.deepEqual(input, { peerId: request.peerId, token });
    assert.equal(confirm(), true);
    return { status: 'ready', devices: [{ label: '••• 12345678', token: candidate }] };
  });
  const alternateRequest = t.mock.fn(async (input, confirm) => {
    assert.deepEqual(input, { peerId: request.peerId, token: candidate });
    assert.equal(confirm(), true);
    current = false;
    return { status: 'requested' };
  });
  const api = fixture(undefined, undefined, undefined, { capture: () => ({ confirm: () => current }), alternateList, alternateRequest });
  assert.deepEqual(await api.alternateList({ peerId: request.peerId, token, rawDeviceId: 'x' }), { status: 'unavailable' });
  assert.deepEqual(await api.alternateRequest({ peerId: request.peerId, token: 'a'.repeat(64) }), { status: 'unavailable' });
  assert.deepEqual(await api.alternateList({ peerId: request.peerId, token }),
    { status: 'ready', devices: [{ label: '••• 12345678', token: candidate }] });
  assert.equal(alternateRequest.mock.callCount(), 0);
  assert.deepEqual(await api.alternateRequest({ peerId: request.peerId, token: candidate }), { status: 'locked' });
  assert.deepEqual(await api.alternateList({ peerId: request.peerId, token }), { status: 'locked' });
  assert.equal(alternateRequest.mock.callCount(), 1);
});

test('alternate invitations IPC keeps acceptance separate and does not reply after document replacement', async t => {
  let current = true;
  const token = 'e'.repeat(32);
  const invitation = 'f'.repeat(32);
  const alternateInvitations = t.mock.fn(async (input, confirm) => {
    assert.deepEqual(input, { peerId: request.peerId, token });
    assert.equal(confirm(), true);
    return { status: 'ready', items: [{ label: '••• 12345678', token: invitation }] };
  });
  const alternateAccept = t.mock.fn(async (input, confirm) => {
    assert.deepEqual(input, { peerId: request.peerId, token: invitation });
    assert.equal(confirm(), true);
    current = false;
    return { status: 'accepted' };
  });
  const api = fixture(undefined, undefined, undefined,
    { capture: () => ({ confirm: () => current }), alternateInvitations, alternateAccept });
  assert.deepEqual(await api.alternateAccept({ peerId: request.peerId, token: invitation, ticket: 'internal' }),
    { status: 'unavailable' });
  assert.deepEqual(await api.alternateInvitations({ peerId: request.peerId, token }),
    { status: 'ready', items: [{ label: '••• 12345678', token: invitation }] });
  assert.equal(alternateAccept.mock.callCount(), 0);
  assert.deepEqual(await api.alternateAccept({ peerId: request.peerId, token: invitation }), { status: 'locked' });
  assert.deepEqual(await api.alternateInvitations({ peerId: request.peerId, token }), { status: 'locked' });
  assert.equal(alternateAccept.mock.callCount(), 1);
});

test('addressed text IPC exposes an opaque capability and keeps quotes and raw device locators outside it', async t => {
  const token = 'e'.repeat(32);
  const choice = 'f'.repeat(32);
  const peerId = request.peerId;
  let current = true;
  const selected = { status: 'ready', label: '••• 12345678', token: choice };
  const alternateSendTarget = t.mock.fn(async (input, confirm) => {
    assert.deepEqual(input, { peerId, token });
    assert.equal(confirm(), true);
    return selected;
  });
  const alternateSend = t.mock.fn(async (input, confirm) => {
    assert.deepEqual(input, { peerId, token: choice, text: 'fresh' });
    assert.equal(confirm(), true);
    current = false;
    return { status: 'queued', messageId: 'd'.repeat(64), sendToken: token };
  });
  const api = fixture(undefined, undefined, undefined,
    { capture: () => ({ confirm: () => current }), alternateSendTarget, alternateSend });
  assert.deepEqual(await api.alternateSendTarget({ peerId, token }), selected);
  assert.equal(alternateSend.mock.callCount(), 0);
  const send = { peerId, token: choice, text: 'fresh' };
  assert.deepEqual(await api.alternateSend({ ...send, deviceId: 'a'.repeat(64) }), { status: 'unavailable' });
  assert.deepEqual(await api.alternateSend({ ...send, replyTo: { messageId: 'd'.repeat(64), direction: 'outgoing' } }),
    { status: 'unavailable' });
  assert.deepEqual(await api.alternateSend(send), { status: 'locked' });
  assert.deepEqual(await api.alternateSendTarget({ peerId, token }), { status: 'locked' });
  assert.equal(alternateSend.mock.callCount(), 1);
});

test('Relay diagnostics IPC accepts only the conversation capability and hides a late result', async t => {
  let current = true;
  const token = 'f'.repeat(32);
  const payload = { peerId: request.peerId, token };
  const relayDiagnostics = t.mock.fn(async (input, confirm) => {
    assert.deepEqual(input, payload);
    assert.equal(confirm(), true);
    current = false;
    return { status: 'ready', currentRoute: 'https://relay.pawtalk.net' };
  });
  const api = fixture(undefined, undefined, undefined,
    { capture: () => ({ confirm: () => current }), relayDiagnostics });
  assert.deepEqual(await api.relayDiagnostics({ ...payload, origin: 'https://external.invalid' }), { status: 'unavailable' });
  assert.deepEqual(await api.relayDiagnostics(payload, 'extra'), { status: 'unavailable' });
  assert.equal(relayDiagnostics.mock.callCount(), 0);
  assert.deepEqual(await api.relayDiagnostics(payload), { status: 'locked' });
  assert.equal(relayDiagnostics.mock.callCount(), 1);
});

test('Relay selection probe IPC validates the exact public route and withholds results after navigation', async t => {
  let current = true;
  const route = { relayId: 'b'.repeat(64), generationId: 'c'.repeat(64), origin: 'https://relay.pawtalk.net', tlsFingerprint: 'd'.repeat(64) };
  const payload = { peerId: request.peerId, route };
  const probeRelaySelection = t.mock.fn(async (input, confirm) => {
    assert.deepEqual(input, payload);
    assert.equal(confirm(), true);
    current = false;
    return { status: 'ready', availability: 'reachable', roundTripMs: 18 };
  });
  const api = fixture(undefined, undefined, undefined, { capture: () => ({ confirm: () => current }), probeRelaySelection });
  assert.deepEqual(await api.probeRelaySelection({ ...payload, token: 'not allowed' }), { status: 'unavailable' });
  assert.deepEqual(await api.probeRelaySelection({ ...payload, route: { ...route, origin: 'https://127.0.0.1' } }),
    { status: 'unavailable' });
  assert.equal(probeRelaySelection.mock.callCount(), 0);
  assert.deepEqual(await api.probeRelaySelection(payload), { status: 'locked' });
  assert.equal(probeRelaySelection.mock.callCount(), 1);
});

test('peer profile IPC accepts one peer ID and discards a reply after the document loses access', async () => {
  let active = true;
  const received = [];
  const f = fixture(undefined, undefined, undefined, {
    capture: () => ({ confirm: () => active }),
    async getPeerProfile(input) {
      received.push(['get', input]);
      return { status: 'ready', details: { nickname: 'Peer' } };
    },
    async shareProfile(input) {
      received.push(['share', input]);
      active = false;
      return { status: 'queued' };
    },
  });
  assert.deepEqual(await f.getPeerProfile(request.peerId, 'extra'), { status: 'unavailable' });
  assert.deepEqual(await f.shareProfile({ peerId: request.peerId }), { status: 'unavailable' });
  assert.deepEqual(await f.getPeerProfile(request.peerId), { status: 'ready', details: { nickname: 'Peer' } });
  assert.deepEqual(await f.shareProfile(request.peerId), { status: 'locked' });
  assert.deepEqual(received, [['get', { peerId: request.peerId }], ['share', { peerId: request.peerId }]]);
});

test('backup Relay IPC accepts only the current document and opaque send token', async t => {
  const peerId = request.peerId;
  const token = 'e'.repeat(32);
  const target = { status: 'ready', token: 'f'.repeat(32), label: 'standby.pawtalk.net' };
  let current = true;
  const standbyTarget = t.mock.fn(async input => {
    assert.deepEqual(input, { peerId, token });
    return target;
  });
  const standbySend = t.mock.fn(async (input, confirm) => {
    assert.deepEqual(input, { peerId, token: target.token, text: 'fresh text' });
    assert.equal(confirm(), true);
    current = false;
    return { status: 'queued', messageId: 'c'.repeat(64), sendToken: token };
  });
  const api = fixture(undefined, undefined, undefined, { capture: () => ({ confirm: () => current }), standbyTarget, standbySend });
  assert.deepEqual(await api.standbyTarget({ peerId, token }), target);
  assert.deepEqual(await api.standbyTarget({ peerId, token, route: target.label }), { status: 'unavailable' });
  assert.deepEqual(await api.standbySend({ peerId, token: target.token, text: 'fresh text', relayId: 'd'.repeat(64) }),
    { status: 'unavailable' });
  assert.deepEqual(await api.standbySend({ peerId, token: target.token, text: 'fresh text' }), { status: 'locked' });
  assert.equal(standbyTarget.mock.callCount(), 1);
  assert.equal(standbySend.mock.callCount(), 1);
});

test('outgoing Relay offers disclose only a displayed origin and use a one-shot document-bound token', async t => {
  const profileId = 'a'.repeat(64), peerId = 'b'.repeat(64), peerDeviceId = 'd'.repeat(64);
  const at = 1_800_000_000_000;
  const route = { origin: 'https://candidate.pawtalk.net:9443', relayId: '4'.repeat(64),
    generationId: '5'.repeat(64), tlsFingerprint: '6'.repeat(64) };
  const expected = { route, peerDeviceId, expiresAtMs: at + 1000, privateField: 'scope must stay with trusted Main' };
  const sendOffer = t.mock.fn(async (input, offer) => {
    assert.equal(input.profileId, profileId);
    assert.equal(input.peerId, peerId);
    assert.equal(input.requireCurrent(), true);
    assert.equal(offer, expected);
    return { status: 'submitted' };
  });
  const service = createFriendsHistoryService({ readIdentity: async () => ({ profileId }), mayRead: () => true,
    now: () => at, openStore: async () => ({ close() {} }), messaging: {
      relayCandidates: { list: async () => [], check: async () => null },
      routeProposals: { listOffers: async () => [expected], sendOffer },
    } });
  t.after(() => service.close());
  let document = 0;
  const setup = fixture(undefined, undefined, undefined, { ...service, capture() {
    const current = document;
    return { confirm: () => document === current };
  } });
  const ready = await setup.listRelayCandidates({ peerId });
  const [offer] = ready.offers;
  assert.deepEqual(offer, { token: offer.token, label: 'candidate.pawtalk.net:9443', device: 'DDDDDDDD' });
  assert.equal(sendOffer.mock.callCount(), 0);
  assert.deepEqual(await setup.offerRelayCandidate({ peerId, token: offer.token, route }), { status: 'invalid-request' });
  document++;
  assert.deepEqual(await setup.offerRelayCandidate({ peerId, token: offer.token }), { status: 'locked' });
  const renewed = (await setup.listRelayCandidates({ peerId })).offers[0];
  const input = { peerId, token: renewed.token };
  assert.deepEqual(await setup.offerRelayCandidate(input), { status: 'submitted' });
  assert.deepEqual(await setup.offerRelayCandidate(input), { status: 'unavailable' });
  assert.equal(sendOffer.mock.callCount(), 1);
});
