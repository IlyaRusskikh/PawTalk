'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');
const { setImmediate: nextTurn } = require('node:timers/promises');
const { createRelayInboxWorker } = require('./dm-relay-inbox-worker.cjs');
const { createRelayOutboxWorker } = require('./dm-relay-outbox-worker.cjs');
const { createRelayInteractiveOutboxWorker } = require('./dm-relay-interactive-outbox-worker.cjs');
const { withOrdinaryPriority, createFriendsTypingPriorityScheduler } = require('./friends-typing-priority-scheduler.cjs');
const { createFriendsTypingStockPendingProbe } = require('./friends-typing-stock-pending-probe.cjs');
const { registerFriendsStoreScope } = require('./friends-protected-store-identity.cjs');
const { processFriendsFileOutboxPage } = require('./dm-relay-file-intent-worker.cjs');
const { processPendingAcceptedConsents } = require('./friends-accepted-consent-worker.cjs');
const { issueAcceptedConsentOffer } = require('./friends-accepted-consent-offer.cjs');
const { createTemporaryConsentPacing, processTemporaryFriendsConsents } = require('./friends-temporary-consent-worker.cjs');
const { listFriendsConsentRevocations, queueFriendsConsentRevocationsFromTransaction } =
  require('./friends-consent-revocations.cjs');
const { clearFriendsRelationshipProofFromTransaction } = require('./friends-relationship-proof.cjs');
const { recordLocalFriendsClosureFromTransaction } = require('./friends-relationship-closure.cjs');
const { appendLocalSignedLifecycleClosureFromTransaction } = require('./friends-lifecycle-journal.cjs');
const { stageFromLocalClosureTransaction } = require('./friends-lifecycle-peer-closure-outbox.cjs');
const { invalidateLifecycleFreshness } = require('./friends-lifecycle-freshness.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { listTemporaryConsentsFromTransaction } = require('./friends-temporary-consent.cjs');
const { listHistoricalTemporarySiblingRoutesFromTransaction } = require('./friends-temporary-sibling-route-store.cjs');
const { drainFriendResolutions } = require('./friends-resolution-outbox-worker.cjs');
const { listFirstContactIntents, listUnstagedFirstContactIntents, cancelUnstagedFirstContactIntent } =
  require('./friends-first-contact-intent.cjs');
const { listPendingFriendsTextFromTransaction, consumePendingFriendsTextFromTransaction } = require('./friends-pending-text.cjs');

const { createHash, randomBytes, randomInt } = require('node:crypto');
const { readStoredDMIncomingFile, readStoredDMIncomingFilePresentation, readPendingDMIncomingFileTransfer,
  readExpiredDMIncomingFileRecoverySource } = require('./dm-incoming-file.cjs');
const { maxDMFilePreviewJPEGBytes, maxDMFilePreviewEdge } = require('./dm-file-preview-envelope.cjs');
const { readStoredDMOutgoingFile, readStoredDMOutgoingFileGroup, readDMOutgoingGalleryDelivery,
  observeDMOutgoingGalleryDelivery, readFileIntentPairState, retryFriendsFileIntent, queueFriendsFileRecovery } =
  require('./dm-outgoing-file-intent.cjs');
const { DMTransactionalState } = require('./dm-transactional-state.cjs');
const { projectHistoryAttachment } = require('./dm-history-attachment.cjs');
const { projectArchivedFriendsGallery, projectFriendsGalleryDescriptor } = require('./friends-history-attachment-transfer.cjs');
const { readDMFileCaption } = require('./dm-file-envelope.cjs');
const { maxGalleryFiles } = require('./friends-media-publication.cjs');
const { maxFriendsThumbnailBytes } = require('./friends-received-file-store.cjs');
const { maxFileBytes } = require('./friends-file-crypto.cjs');
const { isFriendsVideoMedia, isFriendsVoiceMedia, maxVoiceBytes } = require('./friends-file-media.cjs');
const { readFriendsInteractiveHistorySnapshot } = require('./friends-interactive-history.cjs');
const { validateFriendsInteractiveJournalLimits } = require('./friends-interactive-journal.cjs');
const { FriendsPairStore, normalizeContactAlias, normalizeFriendsDirectoryQuery, validDraftText } = require('./friends-pair-store.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { readProposedRelayRoute, sameProposalRoute } = require('./dm-relay-route-proposal.cjs');
const { readFriendsRelayAutoRouteFromTransaction } = require('./friends-relay-policy.cjs');
const { readActiveAutoRoute, markActiveAutoRoute, clearActiveAutoRoute } = require('./friends-relay-auto-route-state.cjs');
const { advanceAutoRouteReturn } = require('./friends-relay-auto-route-return.cjs');
const { readNotificationRequest, readNotificationPreferences, writeNotificationPreferences } =
  require('./friends-notification-preferences.cjs');
const { resolveFriendsNotificationPreferences } = require('./friends-notification-policy.cjs');
const { readTextChange } = require('./dm-text-mutation.cjs');
const { readFriendsReadReceiptPreference, resolveFriendsReadReceiptPreference, writeFriendsReadReceiptPreference } =
  require('./friends-read-receipt-preferences.cjs');
const { normalizeSearchQuery, normalizeSearchFilters, scanHistory, validReceivedAt } =
  require('./friends-history-search.cjs');
const { isFriendsChronologicalCursor } = require('./friends-history-transfer.cjs');
const { applyFriendshipEvent } = require('../../../../shared/dm-friendship.mjs');
const { planDMRetry } = require('../../../../shared/dm-retry.mjs');
const { messagePreview } = require('../../../../shared/chat-format.mjs');
const { appendFriendsDraftLinkPreview, listFriendsDraftPreviewLinks } = require('../../../../shared/friends-link-preview.mjs');
const { maxLocalFriendsGIFBytes } = require('../../../../shared/friends-local-gif.mjs');
const { inspectImage } = require('../../../../shared/image.mjs');
const { readFriendsClipboardFiles } = require('../../../../shared/friends-clipboard.mjs');

const profilePattern = /^[a-f0-9]{64}$/;
const cursorPattern = /^[a-f0-9]{32}$/;
const pageSize = 25;
// Pair snapshots can be up to 1 MiB each. Keep directory decode work bounded separately.
const directoryScanSize = 12;
const maxCursors = 128;
const maxReadTokens = 128;
const maxDraftTokens = 128;
const maxSendIntents = 128;
const maxDeliveryStatusIds = 20;
const maxUpdateCursors = 128;
const maxRelationshipTokens = 128;
const maxRequestTokens = 128;
const maxRelayCandidateTokens = 128;
const maxClipboardTextBytes = 64 * 1024; // Same bound as stored protected message text.
const maxAttachmentPreviewBytes = 16 * 1024 * 1024;
const attachmentPreviewMedia = ['image/png', 'image/jpeg', 'image/webp'];
const thumbnailSuperseded = Symbol('thumbnail superseded');
const maxDirectoryPreviewPoints = 160;
const lastConversationNamespace = 'friends-last-conversation';
const alternateTextIntentNamespace = 'friends-alt-text-intent';
const lastConversationVersion = 1;
const friendSinceOffset = 1 + 32;
const lastConversationSize = friendSinceOffset + 8;

class ConversationSendRevoked extends Error {
  constructor(status) {
    super('Friends conversation cannot queue outgoing text');
    this.status = status;
  }
}

class AttachmentActionStopped extends Error {
  constructor(status) {
    super('Friends attachment action stopped');
    this.status = status;
  }
}

class RequestActionRevoked extends Error {
  constructor(status) {
    super('Friends request action lost its authorization');
    this.status = status;
  }
}

function readRequestAction(input) {
  if (!input || typeof input !== 'object' || Reflect.ownKeys(input).length !== 3 ||
      !['peerId', 'token', 'kind'].every(field => Object.hasOwn(input, field))) return null;
  const { peerId, token, kind } = input;
  if (typeof peerId !== 'string' || !profilePattern.test(peerId) ||
      typeof token !== 'string' || !cursorPattern.test(token) || (kind !== 'accept' && kind !== 'decline')) return null;
  return { peerId, token, kind, cursor: null };
}

function readLocalRequestCancellation(input) {
  if (!input || typeof input !== 'object' || Reflect.ownKeys(input).length !== 2 ||
      !['peerId', 'token'].every(field => Object.hasOwn(input, field))) return null;
  if (typeof input.peerId !== 'string' || !profilePattern.test(input.peerId) ||
      typeof input.token !== 'string' || !cursorPattern.test(input.token)) return null;
  return { peerId: input.peerId, token: input.token, cursor: null };
}

function hasInteractiveFields(value, fields) {
  return value && typeof value === 'object' && !Array.isArray(value) && Reflect.ownKeys(value).length === fields.length &&
    fields.every(field => Object.hasOwn(value, field));
}

function readInteractiveText(input, max = 300) {
  if (typeof input !== 'string' || input.length > max * 2) return null;
  const text = input.trim();
  return text && Array.from(text).length <= max ? text : null;
}

const interactiveTarget = (value, kind) => typeof value === 'string' && value.length === kind.length + 65 &&
  value.startsWith(`${kind}-`) && profilePattern.test(value.slice(kind.length + 1));

function readInteractiveAction(input) {
  const fields = ['peerId', 'token', 'messageId', 'direction', 'action'];
  if (!hasInteractiveFields(input, fields)) return null;
  const { peerId, token, messageId, direction, action } = input;
  if (typeof peerId !== 'string' || !profilePattern.test(peerId) || typeof token !== 'string' || !cursorPattern.test(token) ||
      typeof messageId !== 'string' || !profilePattern.test(messageId) || !['incoming', 'outgoing'].includes(direction) ||
      !action || typeof action !== 'object' || !Object.hasOwn(action, 'kind')) return null;
  const scope = { peerId, token, messageId, direction };
  if (action.kind === 'vote' && hasInteractiveFields(action, ['kind', 'choiceId']) &&
      (action.choiceId === null || interactiveTarget(action.choiceId, 'option'))) {
    return { ...scope, action: { kind: 'vote', choiceId: action.choiceId } };
  }
  if (action.kind === 'mark' && hasInteractiveFields(action, ['kind', 'itemId', 'checked']) &&
      interactiveTarget(action.itemId, 'item') && typeof action.checked === 'boolean') {
    return { ...scope, action: { kind: 'mark', itemId: action.itemId, checked: action.checked } };
  }
  if (action.kind === 'close' && hasInteractiveFields(action, ['kind'])) return { ...scope, action: { kind: 'close' } };
  if (action.kind === 'remove' && hasInteractiveFields(action, ['kind', 'itemId']) && interactiveTarget(action.itemId, 'item')) {
    return { ...scope, action: { kind: 'remove', itemId: action.itemId } };
  }
  if (action.kind === 'add' && hasInteractiveFields(action, ['kind', 'text'])) {
    const text = readInteractiveText(action.text);
    return text ? { ...scope, action: { kind: 'add', text } } : null;
  }
  if (action.kind === 'rename' && hasInteractiveFields(action, ['kind', 'itemId', 'text']) && interactiveTarget(action.itemId, 'item')) {
    const text = readInteractiveText(action.text);
    return text ? { ...scope, action: { kind: 'rename', itemId: action.itemId, text } } : null;
  }
  return null;
}

function readInteractiveCreation(input) {
  if (!hasInteractiveFields(input, ['peerId', 'token', 'operationId', 'creation'])) return null;
  const { peerId, token, operationId, creation } = input;
  if (typeof peerId !== 'string' || !profilePattern.test(peerId) ||
      ![token, operationId].every(value => typeof value === 'string' && cursorPattern.test(value))) return null;
  const { kind } = creation ?? {};
  const choices = kind === 'poll';
  if ((!choices && kind !== 'checklist') || !hasInteractiveFields(creation,
    choices ? ['kind', 'title', 'options', 'showInterim'] : ['kind', 'title', 'items'])) return null;
  const title = readInteractiveText(creation.title);
  const entries = choices ? creation.options : creation.items;
  if (!title || !Array.isArray(entries) || entries.length < (choices ? 2 : 1) || entries.length > (choices ? 10 : 100) ||
      (choices && typeof creation.showInterim !== 'boolean')) return null;
  const labels = Array.from(entries, entry => readInteractiveText(entry, choices ? 100 : 300));
  if (labels.some(label => label === null)) return null;
  return { peerId, token, operationId, creation: choices ? { kind, title, options: labels, showInterim: creation.showInterim }
    : { kind, title, items: labels } };
}

function readRequest(request, operation) {
  const addressed = operation === 'read' || operation === 'conversation';
  const directory = operation === 'friends' || operation === 'requests' || operation === 'blocked';
  if (!request || typeof request !== 'object' || Array.isArray(request) ||
      Reflect.ownKeys(request).some(key => key !== 'cursor' && (!addressed || key !== 'peerId') &&
        (operation !== 'friends' || (key !== 'hiddenOnly' && key !== 'onlineOnly')) && (!directory || key !== 'query'))) return null;
  if (addressed && (typeof request.peerId !== 'string' || !profilePattern.test(request.peerId))) return null;
  const hiddenOnly = Object.hasOwn(request, 'hiddenOnly');
  if (hiddenOnly && request.hiddenOnly !== true) return null;
  const onlineOnly = Object.hasOwn(request, 'onlineOnly');
  if (onlineOnly && request.onlineOnly !== true) return null;
  if (operation === 'blocked' && (!Object.hasOwn(request, 'cursor') || request.cursor === undefined)) return null;
  const hasQuery = Object.hasOwn(request, 'query');
  const query = hasQuery ? normalizeFriendsDirectoryQuery(request.query) : null;
  if (hasQuery && query === undefined) return null;
  const cursor = request.cursor === undefined ? null : request.cursor;
  if (cursor !== null && (typeof cursor !== 'string' || !cursorPattern.test(cursor))) return null;
  return { peerId: addressed ? request.peerId : null, cursor, hiddenOnly, onlineOnly, ...(directory ? { query } : {}) };
}

function readRelationshipRequest(input, change) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || !Object.hasOwn(input, 'peerId') ||
      Reflect.ownKeys(input).length !== (change ? 3 : 1)) return null;
  const { peerId } = input;
  if (typeof peerId !== 'string' || !profilePattern.test(peerId)) return null;
  if (!change) return { peerId, cursor: null };
  if (!Object.hasOwn(input, 'action') || !Object.hasOwn(input, 'token')) return null;
  const { action, token } = input;
  if (!['remove', 'block', 'unblock'].includes(action) || typeof token !== 'string' || !cursorPattern.test(token)) return null;
  return { peerId, action, token, cursor: null };
}

function currentRelationship(pair, readAt) {
  if (!Number.isSafeInteger(readAt) || readAt <= 0) throw new Error('Invalid Friends clock');
  if (!pair || pair.changedAtMs > readAt) return null;
  if (pair.blocked) return 'blocked';
  return pair.friendSinceMs !== null ? 'friends' : null;
}

function readContactUpdate(request, field) {
  if (!request || typeof request !== 'object' || Array.isArray(request) ||
      Reflect.ownKeys(request).length !== 2 || !Object.hasOwn(request, 'peerId') || !Object.hasOwn(request, field) ||
      typeof request.peerId !== 'string' || !profilePattern.test(request.peerId)) return null;
  const value = request[field];
  if (field === 'fingerprint') {
    return value === null || (typeof value === 'string' && profilePattern.test(value))
      ? { peerId: request.peerId, fingerprint: value, cursor: null } : null;
  }
  if (field !== 'alias') return typeof value === 'boolean' ? { peerId: request.peerId, [field]: value, cursor: null } : null;
  const alias = normalizeContactAlias(value);
  return alias === undefined ? null : { peerId: request.peerId, alias, cursor: null };
}

function readDraftRequest(request) {
  if (!request || typeof request !== 'object' || Array.isArray(request) ||
      Reflect.ownKeys(request).length !== 3 || !Object.hasOwn(request, 'peerId') ||
      !Object.hasOwn(request, 'text') || !Object.hasOwn(request, 'token') ||
      typeof request.peerId !== 'string' || !profilePattern.test(request.peerId) ||
      typeof request.token !== 'string' || !cursorPattern.test(request.token) ||
      !validDraftText(request.text)) return null;
  return { peerId: request.peerId, text: request.text, token: request.token, cursor: null };
}

function readLinkPreviewRequest(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Reflect.ownKeys(input).length !== 4 || !['peerId', 'token', 'text', 'href'].every(key => Object.hasOwn(input, key))) return null;
  const { peerId, token, text, href } = input;
  const draft = readDraftRequest({ peerId, token, text });
  if (!draft || typeof href !== 'string' || href.length > 2048) return null;
  return listFriendsDraftPreviewLinks(text).includes(href) ? { ...draft, href } : null;
}

function readSendRequest(request) {
  if (!request || typeof request !== 'object' || Array.isArray(request)) return null;
  if (!Object.hasOwn(request, 'replyTo')) return readDraftRequest(request);
  if (Reflect.ownKeys(request).length !== 4 ||
      !['peerId', 'text', 'token'].every(key => Object.hasOwn(request, key))) return null;
  const { peerId, text, token, replyTo } = request;
  const base = readDraftRequest({ peerId, text, token });
  if (!base || !replyTo || typeof replyTo !== 'object' || Array.isArray(replyTo) ||
      Reflect.ownKeys(replyTo).length !== 2 || !Object.hasOwn(replyTo, 'messageId') ||
      !Object.hasOwn(replyTo, 'direction')) return null;
  const { messageId, direction } = replyTo;
  if (typeof messageId !== 'string' || !profilePattern.test(messageId) ||
      (direction !== 'incoming' && direction !== 'outgoing')) return null;
  return { ...base, replyTo: Object.freeze({ messageId, author: direction === 'outgoing' ? 'sender' : 'recipient' }) };
}

function readAlternateIPCRequest(request) {
  if (!request || typeof request !== 'object' || Array.isArray(request) || Reflect.ownKeys(request).length !== 2 ||
      !Object.hasOwn(request, 'peerId') || !Object.hasOwn(request, 'token') || typeof request.peerId !== 'string' ||
      !profilePattern.test(request.peerId) || typeof request.token !== 'string' || !cursorPattern.test(request.token)) return null;
  return { peerId: request.peerId, token: request.token };
}

function readRelayCandidateRequest(request, check) {
  if (!request || typeof request !== 'object' || Array.isArray(request) ||
      Reflect.ownKeys(request).length !== (check ? 2 : 1) || !Object.hasOwn(request, 'peerId') ||
      typeof request.peerId !== 'string' || request.peerId.length !== 64 || !profilePattern.test(request.peerId)) return null;
  if (!check) return { peerId: request.peerId };
  if (!Object.hasOwn(request, 'token') || typeof request.token !== 'string' || request.token.length !== 32 ||
      !cursorPattern.test(request.token)) return null;
  return { peerId: request.peerId, token: request.token };
}

function projectRelayCandidate(candidate, now, check) {
  const { status, revision, expiresAtMs } = candidate ?? {};
  const route = readProposedRelayRoute(candidate?.route);
  if (!route || (status !== 'pending-admission' && status !== 'pending-compatibility' &&
      !(check && ['ready-to-confirm', 'awaiting-peer-confirmation', 'confirmed-standby'].includes(status))) ||
      !Number.isSafeInteger(revision) || revision <= 0 || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= now) return null;
  return { status, route, revision, expiresAtMs,
    ...(status === 'ready-to-confirm' && candidate.canConfirm === true && { canConfirm: true }) };
}

async function readAlternateTextIntent(tx, slot) {
  const raw = await tx.getState(alternateTextIntentNamespace, slot.key);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 512) throw new Error('Invalid addressed draft intent');
    const value = JSON.parse(raw.toString('utf8'));
    const { targetDigest, messageId, contentDigest, textDigest, friendSinceMs, pairRevision } = value ?? {};
    if (!Object.values({ targetDigest, messageId, contentDigest, textDigest }).every(field =>
      typeof field === 'string' && profilePattern.test(field)) ||
        ![friendSinceMs, pairRevision].every(field => Number.isSafeInteger(field) && field > 0)) {
      throw new Error('Invalid addressed draft intent');
    }
    return friendSinceMs === slot.friendSinceMs && pairRevision === slot.pairRevision
      ? { targetDigest, messageId, contentDigest, textDigest: Buffer.from(textDigest, 'hex'),
        friendSinceMs, pairRevision, peerId: slot.peerId } : null;
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
  }
}

async function writeAlternateTextIntent(tx, slot, targetDigest, intent) {
  const raw = Buffer.from(JSON.stringify({ targetDigest, messageId: intent.messageId, contentDigest: intent.contentDigest,
    textDigest: intent.textDigest.toString('hex'), friendSinceMs: slot.friendSinceMs, pairRevision: slot.pairRevision }));
  try { await tx.putState(alternateTextIntentNamespace, slot.key, raw); } finally { raw.fill(0); }
}

function readDeliveryStatusRequest(request) {
  if (!request || typeof request !== 'object' || Array.isArray(request) || Reflect.ownKeys(request).length !== 3 ||
      !['peerId', 'token', 'messageIds'].every(key => Object.hasOwn(request, key))) return null;
  const { peerId, token, messageIds } = request;
  if (typeof peerId !== 'string' || !profilePattern.test(peerId) || typeof token !== 'string' || !cursorPattern.test(token) ||
      !Array.isArray(messageIds) || !messageIds.length || messageIds.length > maxDeliveryStatusIds) return null;
  const ids = [...messageIds];
  if (ids.some(id => typeof id !== 'string' || !profilePattern.test(id)) || new Set(ids).size !== ids.length) return null;
  return { peerId, token, messageIds: ids, cursor: null };
}

function readConversationUpdateRequest(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      !['peerId', 'token', 'cursor'].every(field => Object.hasOwn(input, field))) return null;
  const withAttachments = Object.hasOwn(input, 'attachmentMessageIds');
  if (Reflect.ownKeys(input).length !== (withAttachments ? 4 : 3)) return null;
  const { peerId, token, cursor } = input;
  if (typeof peerId !== 'string' || !profilePattern.test(peerId) || typeof token !== 'string' ||
      !cursorPattern.test(token) || typeof cursor !== 'string' || !cursorPattern.test(cursor)) return null;
  let attachmentMessageIds;
  if (withAttachments) {
    if (!Array.isArray(input.attachmentMessageIds) || !input.attachmentMessageIds.length ||
        input.attachmentMessageIds.length > maxDeliveryStatusIds) return null;
    attachmentMessageIds = [...input.attachmentMessageIds];
    if (attachmentMessageIds.some(id => typeof id !== 'string' || !profilePattern.test(id)) ||
        new Set(attachmentMessageIds).size !== attachmentMessageIds.length) return null;
  }
  return { peerId, token, updateCursor: cursor, cursor: null, attachmentMessageIds };
}

function readSearchRequest(request) {
  if (!request || typeof request !== 'object' || Array.isArray(request) ||
      !Object.hasOwn(request, 'peerId') ||
      !Object.hasOwn(request, 'query') || !Object.hasOwn(request, 'cursor')) return null;
  const hasFilters = Object.hasOwn(request, 'filters');
  if (Reflect.ownKeys(request).length !== (hasFilters ? 4 : 3)) return null;
  const { peerId, cursor } = request;
  if (peerId !== null && (typeof peerId !== 'string' || !profilePattern.test(peerId))) return null;
  if (cursor !== null && (typeof cursor !== 'string' || !cursorPattern.test(cursor))) return null;
  const query = normalizeSearchQuery(request.query);
  const filters = hasFilters ? normalizeSearchFilters(request.filters) : { fromMs: null, toMs: null, linksOnly: false, incomingOnly: false };
  if (query === null || !filters || (filters.incomingOnly && peerId === null) ||
      (!query && peerId === null && !filters.senderId && !filters.attachmentKind &&
        filters.fromMs === null && filters.toMs === null && !filters.linksOnly)) return null;
  const searchKey = JSON.stringify([query, filters.fromMs, filters.toMs, filters.linksOnly, filters.incomingOnly,
    filters.senderId ?? null, filters.attachmentKind ?? null]);
  return { peerId, query, filters, cursor, searchKey };
}

function readRemoveRequest(request) {
  if (!request || typeof request !== 'object' || Array.isArray(request) ||
      !Object.hasOwn(request, 'peerId') || !Object.hasOwn(request, 'messageId') ||
      typeof request.peerId !== 'string' || !profilePattern.test(request.peerId) ||
      typeof request.messageId !== 'string' || !profilePattern.test(request.messageId)) return null;
  const outgoing = Object.hasOwn(request, 'direction');
  if (Reflect.ownKeys(request).length !== (outgoing ? 3 : 2) || (outgoing && request.direction !== 'outgoing')) return null;
  return { peerId: request.peerId, messageId: request.messageId, outgoing, cursor: null };
}

function readClearRequest(request) {
  if (!request || typeof request !== 'object' || Array.isArray(request) ||
      !Object.hasOwn(request, 'peerId') ||
      typeof request.peerId !== 'string' || !profilePattern.test(request.peerId)) return null;
  const conversation = Object.hasOwn(request, 'scope');
  if (Reflect.ownKeys(request).length !== (conversation ? 2 : 1) || (conversation && request.scope !== 'conversation')) return null;
  return { peerId: request.peerId, conversation, cursor: null };
}

function readBookmarkRequest(request, list) {
  if (!request || typeof request !== 'object' || Array.isArray(request) ||
      !Object.hasOwn(request, 'peerId') || typeof request.peerId !== 'string' || !profilePattern.test(request.peerId)) return null;
  if (list) {
    if (Reflect.ownKeys(request).length !== 2 || !Object.hasOwn(request, 'cursor') ||
        (request.cursor !== null && (typeof request.cursor !== 'string' || !cursorPattern.test(request.cursor)))) return null;
    return { peerId: request.peerId, cursor: request.cursor };
  }
  const hasDirection = Object.hasOwn(request, 'direction');
  if (Reflect.ownKeys(request).length !== (hasDirection ? 4 : 3) || !Object.hasOwn(request, 'messageId') ||
      typeof request.messageId !== 'string' || !profilePattern.test(request.messageId) ||
      !Object.hasOwn(request, 'bookmarked') || typeof request.bookmarked !== 'boolean' ||
      (hasDirection && !['incoming', 'outgoing'].includes(request.direction))) return null;
  return { peerId: request.peerId, messageId: request.messageId, bookmarked: request.bookmarked, cursor: null,
    ...(hasDirection && { outgoing: request.direction === 'outgoing' }) };
}

function readAttachmentSelection(input, fields) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || Reflect.ownKeys(input).length !== fields.length + 1 ||
      !Object.hasOwn(input, 'peerId') || typeof input.peerId !== 'string' || !profilePattern.test(input.peerId)) return null;
  const selection = { peerId: input.peerId };
  for (const field of fields) {
    if (field === 'thumbnail' || field === 'recover') {
      if (!Object.hasOwn(input, field) || input[field] !== true) return null;
      selection[field] = true;
      continue;
    }
    const pattern = field === 'token' ? cursorPattern : profilePattern;
    if (!Object.hasOwn(input, field) || typeof input[field] !== 'string') return null;
    if (field === 'direction' ? input[field] !== 'outgoing' : !pattern.test(input[field])) return null;
    selection[field] = input[field];
  }
  return selection;
}

function readAttachmentDownloadSelection(input) {
  return readAttachmentSelection(input, input && Object.hasOwn(input, 'recover') ? ['messageId', 'recover'] : ['messageId']);
}

function readAttachmentPreviewSelection(input) {
  const fields = ['messageId'];
  if (input && typeof input === 'object') {
    if (Object.hasOwn(input, 'direction')) fields.push('direction');
    if (Object.hasOwn(input, 'thumbnail')) fields.push('thumbnail');
  }
  return readAttachmentSelection(input, fields);
}

function readVoiceAttachmentSelection(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Reflect.ownKeys(input).length !== 4 || !['peerId', 'token', 'mediaType', 'bytes'].every(key => Object.hasOwn(input, key))) return null;
  const { peerId, token, mediaType, bytes } = input;
  const selection = readAttachmentSelection({ peerId, token }, ['token']);
  if (!selection || !isFriendsVoiceMedia(mediaType) || !(bytes instanceof Uint8Array) ||
      !(bytes.buffer instanceof ArrayBuffer) || bytes.byteOffset !== 0 || bytes.buffer.byteLength !== bytes.byteLength ||
      bytes.byteLength === 0 || bytes.byteLength > maxVoiceBytes) return null;
  return { ...selection, voice: { mediaType, bytes } };
}

function readGalleryAction(input, action) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  const fields = ['peerId', 'token'];
  if (action !== 'get' && action !== 'close' &&
      ((action !== 'select' && action !== 'paste') || Object.hasOwn(input, 'draftToken'))) fields.push('draftToken');
  if (action === 'paste') fields.push('files');
  if (action === 'remove') fields.push('attachmentId');
  if (action === 'send') fields.push('caption');
  if (action === 'close' && Object.hasOwn(input, 'discard')) {
    if (input.discard !== true) return null;
    fields.push('discard');
  }
  if (Reflect.ownKeys(input).length !== fields.length || !fields.every(field => Object.hasOwn(input, field))) return null;
  const { peerId, token, draftToken, attachmentId, caption } = input;
  if (typeof peerId !== 'string' || peerId.length !== 64 || !profilePattern.test(peerId) ||
      typeof token !== 'string' || token.length !== 32 || !cursorPattern.test(token) ||
      (fields.includes('draftToken') && (typeof draftToken !== 'string' || draftToken.length !== 32 || !cursorPattern.test(draftToken))) ||
      (action === 'paste' && !readFriendsClipboardFiles(input.files)) ||
      (action === 'remove' && (typeof attachmentId !== 'string' || attachmentId.length !== 64 || !profilePattern.test(attachmentId)))) return null;
  try { if (action === 'send') readDMFileCaption(caption); } catch { return null; }
  return Object.fromEntries(fields.map(field => [field, input[field]]));
}

function validAttachmentPreview(preview, thumbnail) {
  if (!(preview?.bytes instanceof ArrayBuffer) || preview.bytes.byteLength === 0) return false;
  const length = preview.bytes.byteLength;
  if (thumbnail) {
    if (preview.kind !== undefined) return false;
    if (preview.mediaType === 'image/png') return length <= maxFriendsThumbnailBytes;
    if (preview.mediaType !== 'image/jpeg' || length > maxDMFilePreviewJPEGBytes) return false;
    const bytes = new Uint8Array(preview.bytes);
    if (bytes.at(-2) !== 0xff || bytes.at(-1) !== 0xd9) return false;
    const image = inspectImage(bytes);
    return image?.mime === 'image/jpeg' && Math.max(image.width, image.height) <= maxDMFilePreviewEdge;
  }
  if (preview.kind === 'gif') return preview.mediaType === 'image/gif' && length <= maxLocalFriendsGIFBytes;
  if (preview.kind === 'voice') return isFriendsVoiceMedia(preview.mediaType) && length <= maxVoiceBytes;
  if (preview.kind === 'video') return isFriendsVideoMedia(preview.mediaType) && length <= maxFileBytes;
  return preview.kind === undefined && attachmentPreviewMedia.includes(preview.mediaType) && length <= maxAttachmentPreviewBytes;
}

function clearAttachmentPreview(preview) {
  if (preview?.bytes instanceof ArrayBuffer && preview.bytes.byteLength) new Uint8Array(preview.bytes).fill(0);
}

function attachmentStamp(record) {
  return createHash('sha256').update(JSON.stringify(record)).digest('hex');
}

function readLastConversation(record) {
  if (!Buffer.isBuffer(record) || record.length !== lastConversationSize ||
      record[0] !== lastConversationVersion) return null;
  const friendSinceMs = Number(record.readBigUInt64BE(friendSinceOffset));
  if (!Number.isSafeInteger(friendSinceMs) || friendSinceMs <= 0) return null;
  return { peerId: record.toString('hex', 1, friendSinceOffset), friendSinceMs };
}

function encodeLastConversation(peerId, friendSinceMs) {
  const record = Buffer.alloc(lastConversationSize);
  record[0] = lastConversationVersion;
  record.write(peerId, 1, 32, 'hex');
  record.writeBigUInt64BE(BigInt(friendSinceMs), friendSinceOffset);
  return record;
}

function usesTimelineCursor(cursor) {
  return cursor?.phase === 'timeline' || cursor?.phase === 'chronological';
}

const deliveryStatuses = new Set(['queued', 'authorization-required', 'relay-accepted', 'device-delivered', 'read', 'expired', 'delivery-uncertain']);
const draftRestoreCandidate = Symbol('Friends draft restore candidate');

function projectDeliveryFacts({ deliveryStatus, relayStorage, canRetryText, draftRestoreDeviceId, waitingForDevices, relayWasAccepted }) {
  if (!deliveryStatuses.has(deliveryStatus) ||
      (relayStorage !== undefined && !['volatile', 'persistent'].includes(relayStorage)) ||
      (canRetryText !== undefined && (canRetryText !== true || deliveryStatus !== 'expired')) ||
      (draftRestoreDeviceId !== undefined && (typeof draftRestoreDeviceId !== 'string' ||
        !profilePattern.test(draftRestoreDeviceId) || deliveryStatus !== 'expired' || canRetryText)) ||
      (waitingForDevices !== undefined && (waitingForDevices !== true || deliveryStatus !== 'queued')) ||
      (relayWasAccepted !== undefined && (relayWasAccepted !== true || deliveryStatus !== 'delivery-uncertain'))) {
    throw new Error('Invalid outgoing Friends delivery status');
  }
  return { deliveryStatus, ...(relayStorage && { relayStorage }), ...(canRetryText && { canRetryText }),
    ...(draftRestoreDeviceId && { [draftRestoreCandidate]: draftRestoreDeviceId }),
    ...(waitingForDevices && { waitingForDevices }), ...(relayWasAccepted && { relayWasAccepted }) };
}

function projectPage(page, includeReceivedAt = false, outgoingMode = false, canRequestRecovery = false) {
  if (!Array.isArray(page?.items) || page.items.length > pageSize) throw new Error('Invalid Friends history page');
  const items = page.items.map(item => {
    const { messageId, text, sequence, receivedAtMs, bookmarked } = item ?? {};
    if (typeof messageId !== 'string' || !profilePattern.test(messageId) ||
        typeof text !== 'string' || !text.length || Buffer.byteLength(text) > 64 * 1024 ||
        (sequence !== null && (!Number.isSafeInteger(sequence) || sequence <= 0)) ||
        (bookmarked !== undefined && bookmarked !== true)) {
      throw new Error('Invalid Friends history item');
    }
    const projection = { messageId, text, sequence };
    if (item.edited === true) projection.edited = true;
    if (item.attachment !== undefined) {
      projection.attachment = projectHistoryAttachment(item.attachment);
      if (projection.text !== projection.attachment.name) throw new Error('Invalid Friends attachment text');
      if (item.attachmentPreviewOnly === true) {
        if (item.historyImported !== true || item.attachmentThumbnailAvailable !== true ||
            !['image', 'video'].includes(projection.attachment.kind)) throw new Error('Invalid imported Friends preview state');
        projection.attachmentPreviewOnly = true;
      }
      if (item.historyImported === true && item.attachmentThumbnailAvailable === true) {
        projection.attachmentThumbnailAvailable = true;
      }
      if (item.historyImported === true && item.attachmentGroup !== undefined &&
          (projection.attachment.kind === 'image' || projection.attachment.kind === 'video')) {
        projection.attachmentGroup = projectArchivedFriendsGallery(item.attachmentGroup);
      }
    }
    if (item.attachmentDownload !== undefined || item.attachmentExpiresAtMs !== undefined ||
        item.attachmentRequestExpiresAtMs !== undefined) {
      if (!projection.attachment || item.direction === 'outgoing' ||
          !['remote', 'queued', 'expired', 'recovering'].includes(item.attachmentDownload) ||
          (item.attachmentExpiresAtMs !== undefined && !validReceivedAt(item.attachmentExpiresAtMs))) {
        throw new Error('Invalid Friends attachment availability');
      }
      projection.attachmentDownload = item.attachmentDownload;
      if (item.attachmentExpiresAtMs !== undefined) projection.attachmentExpiresAtMs = item.attachmentExpiresAtMs;
      if (canRequestRecovery && item.attachmentExpiresAtMs !== undefined) projection.attachmentRecoveryAvailable = true;
      if (item.attachmentDownload === 'recovering' && !validReceivedAt(item.attachmentRequestExpiresAtMs)) {
        throw new Error('Missing Friends recovery request deadline');
      }
      if (item.attachmentRequestExpiresAtMs !== undefined) {
        if (!['queued', 'recovering'].includes(item.attachmentDownload) || !validReceivedAt(item.attachmentRequestExpiresAtMs) ||
            !validReceivedAt(item.attachmentExpiresAtMs) ||
            (item.attachmentDownload === 'queued' && item.attachmentRequestExpiresAtMs > item.attachmentExpiresAtMs)) {
          throw new Error('Invalid Friends attachment request deadline');
        }
        projection.attachmentRequestExpiresAtMs = item.attachmentRequestExpiresAtMs;
      }
    }
    if (outgoingMode && item.replyTo !== undefined) {
      const reply = item.replyTo;
      if (!reply || typeof reply.messageId !== 'string' || !profilePattern.test(reply.messageId) ||
          !['incoming', 'outgoing'].includes(reply.direction) ||
          !['available', 'unavailable'].includes(reply.status) ||
          (reply.attachment !== undefined && !(reply.attachment === true && reply.status === 'available')) ||
          (reply.status === 'available' && (typeof reply.preview !== 'string' || Buffer.byteLength(reply.preview) > 1024))) {
        throw new Error('Invalid Friends reply preview');
      }
      projection.replyTo = { messageId: reply.messageId, direction: reply.direction, status: reply.status,
        ...(reply.status === 'available' && { preview: reply.preview }),
        ...(reply.attachment === true && { attachment: true }) };
    }
    if (bookmarked) projection.bookmarked = true;
    if (outgoingMode && item.direction === 'outgoing') {
      const { sentAtMs, deliveryStatus, relayStorage, canRetryText, draftRestoreDeviceId, waitingForDevices, relayWasAccepted } = item;
      const imported = item.historyImported === true;
      if (sequence !== null || !validReceivedAt(sentAtMs) ||
          (imported && (deliveryStatus !== undefined || waitingForDevices !== undefined || relayWasAccepted !== undefined)) ||
          (relayStorage !== undefined && (imported || !['volatile', 'persistent'].includes(relayStorage))) ||
          (canRetryText !== undefined && (canRetryText !== true || deliveryStatus !== 'expired' || item.attachment || imported)) ||
          (draftRestoreDeviceId !== undefined && (item.attachment || imported)) ||
          (item.attachment && (waitingForDevices !== undefined || relayWasAccepted !== undefined))) {
        throw new Error('Invalid outgoing Friends history item');
      }
      return { ...projection, direction: 'outgoing', sentAtMs, ...(item.canBookmark === true && { canBookmark: true }),
        ...(outgoingMode === 'delivery' && !imported && {
          ...projectDeliveryFacts(item),
          ...(item.canMutateText === true && !item.attachment && { canMutateText: true }),
        }) };
    }
    if (includeReceivedAt && receivedAtMs !== undefined) {
      if (!validReceivedAt(receivedAtMs)) throw new Error('Invalid Friends receive time');
      projection.receivedAtMs = receivedAtMs;
    }
    return projection;
  });
  const cursor = page.nextCursor;
  if (cursor === null) return { payload: { items }, cursor };
  if (typeof cursor?.before !== 'string' ||
      !(((cursor.phase === 'recent' || (outgoingMode && cursor.phase === 'timeline')) && /^\d{16}$/.test(cursor.before)) ||
        (outgoingMode && cursor.phase === 'chronological' && isFriendsChronologicalCursor(cursor.before)) ||
        (cursor.phase === 'legacy' && (cursor.before === '' || profilePattern.test(cursor.before))))) {
    throw new Error('Invalid Friends history cursor');
  }
  return { payload: { items }, cursor: { phase: cursor.phase, before: cursor.before } };
}

function projectBookmarkPage(page) {
  const { payload } = projectPage({ items: page?.items, nextCursor: null }, false, true);
  if (payload.items.some(item => item.bookmarked !== true) ||
      (page.nextCursor !== null && (typeof page.nextCursor !== 'string' ||
        !/^(?:[a-f0-9]{64}|outgoing:(?:[a-f0-9]{64})?)$/.test(page.nextCursor)))) {
    throw new Error('Invalid Friends bookmark page');
  }
  return { payload, cursor: page.nextCursor };
}

function conversationCoverage(page, items) {
  if (page.coverage === undefined) return items.filter(item => item.sequence !== null).map(item => item.sequence);
  const coverage = page.coverage;
  if (!Array.isArray(coverage) || coverage.length > pageSize ||
      !coverage.every((sequence, index) => Number.isSafeInteger(sequence) && sequence > 0 &&
        (index === 0 || sequence < coverage[index - 1])) ||
      items.some(item => item.sequence !== null && !coverage.includes(item.sequence))) {
    throw new Error('Invalid Friends conversation coverage');
  }
  return coverage;
}

function coverUnread(snapshot, coverage) {
  if (!snapshot || snapshot.nextSequence === null) return { snapshot, markThrough: null };
  let nextSequence = snapshot.nextSequence;
  for (const sequence of coverage) {
    if (sequence !== nextSequence) return { snapshot: { ...snapshot, nextSequence: null }, markThrough: null };
    if (sequence === snapshot.unreadFrom) {
      return { snapshot: { ...snapshot, nextSequence: null }, markThrough: snapshot.head };
    }
    nextSequence--;
  }
  return { snapshot: { ...snapshot, nextSequence }, markThrough: null };
}

function projectDirectoryPreview(item) {
  if (item === null) return null;
  if (typeof item?.text !== 'string' || !item.text.length || Buffer.byteLength(item.text) > maxClipboardTextBytes) {
    throw new Error('Invalid Friends directory preview');
  }
  const summary = item.attachment === undefined ? messagePreview(item.text) : projectHistoryAttachment(item.attachment).name;
  const points = Array.from(summary.replace(/[\s\p{Bidi_Control}]+/gu, ' ').trim());
  const text = points.length > maxDirectoryPreviewPoints ? points.slice(0, maxDirectoryPreviewPoints).join('') + '…' : points.join('');
  const atMs = item.direction === 'outgoing' ? item.sentAtMs : item.receivedAtMs;
  const preview = { text, ...(validReceivedAt(atMs) && { atMs }) };
  if (item.direction === 'outgoing' && item.historyImported !== true) {
    if (!validReceivedAt(atMs)) throw new Error('Invalid outgoing Friends directory preview');
    const { deliveryStatus, waitingForDevices } = projectDeliveryFacts(item);
    preview.deliveryStatus = deliveryStatus;
    if (waitingForDevices) preview.waitingForDevices = true;
  }
  return preview;
}

function projectConversations(page) {
  if (!Array.isArray(page?.peers) || page.peers.length > pageSize) throw new Error('Invalid Friends conversation page');
  let previous;
  const peers = page.peers.map(peer => {
    if (typeof peer !== 'string' || !profilePattern.test(peer) || (previous && peer >= previous)) {
      throw new Error('Invalid Friends conversation peer');
    }
    previous = peer;
    return peer;
  });
  const cursor = page.nextCursor;
  if (cursor !== null && (typeof cursor !== 'string' || !profilePattern.test(cursor) || (previous && cursor > previous))) {
    throw new Error('Invalid Friends conversation cursor');
  }
  return { payload: { peers }, cursor };
}

function createFriendsHistoryService({ readIdentity, openStore, initializeStore, mayRead, now = Date.now, onBadgeChanged, onTimelineChanged,
  onTypingControl,
  onNotificationCandidate, onFirstContactAttempt, onTextOutboxAttempt, onFileOutboxAttempt, onFileInboxAttempt, onResolutionAttempt,
  readRelayDiagnostics, readRelaySelectionMissing, readRelaySelectionDevice, readOwnProfileDetails,
  messaging, attachmentFiles, fetchLinkPreview, signLifecycleClosure, enablePeerClosureControl = false,
  typingPriority, enableTypingPriorityCandidate = false }) {
  if (enableTypingPriorityCandidate && typingPriority !== undefined) {
    throw new Error('Typing priority candidate cannot use external producer hooks');
  }
  const priority = category => typingPriority?.[category] ?? current?.typingPriority?.hooks?.[category];
  const interactiveHistoryLimits = messaging?.interactiveHistoryLimits === undefined ? undefined
    : Object.freeze(validateFriendsInteractiveJournalLimits(messaging.interactiveHistoryLimits));
  const temporaryConsentPacing = messaging?.temporaryConsent && createTemporaryConsentPacing();
  const cursors = new Map();
  const searchCursors = new Map();
  const bookmarkCursors = new Map();
  const readTokens = new Map();
  const draftTokens = new Map();
  let linkPreviewDraftToken;
  let linkPreviewRequest;
  const relationshipTokens = new Map();
  const requestTokens = new Map();
  const localRequestTokens = new Map();
  const sendIntents = new Map();
  const autoRouteSuccesses = new Map();
  const alternateDeviceTokens = new Map();
  const relayCandidateTokens = new Map();
  let relayDiagnosticsSlot;
  let relaySelectionProbe;
  let relayCandidateOperation;
  let relayCandidateConfirmation = false;
  let revision = 0;
  let current;
  let active;
  let pendingDraft;
  let sendSlot;
  let deliverySlot;
  let sending;
  let attachmentAction = false;
  let attachmentTransfer;
  let thumbnailAction = false;
  let thumbnailTransfer;
  let thumbnailAudience;
  let attachmentAudience;
  let attachmentSlot;
  let attachmentAudienceGeneration = 0;
  let closure = Promise.resolve();
  let ended = false;
  let failed = false;
  const runOutsideWriter = AsyncLocalStorage.snapshot();

  function initializeTypingPriority(lease, epoch) {
    if (!enableTypingPriorityCandidate) return;
    const scopes = () => {
      if (current !== lease || !allowed(epoch) || !lease.acceptedConsent ||
          acceptedConsentProvider()?.sendReadReceipts !== true) return null;
      const deviceId = lease.outbox?.deviceId;
      if (!profilePattern.test(deviceId ?? '') || !lease.outbox?.worker ||
          lease.fileOutbox?.deviceId !== deviceId || !lease.fileOutbox?.worker ||
          lease.interactiveOutbox?.deviceId !== deviceId || !lease.interactiveOutbox?.worker ||
          typeof lease.interactiveOutbox?.outbox?.hasPendingFromTransaction !== 'function') return null;
      return { deviceId, interactiveOutbox: lease.interactiveOutbox.outbox };
    };
    const scheduler = createFriendsTypingPriorityScheduler({ now, async pendingProbe(categories) {
      const scope = scopes();
      if (!scope) throw new Error('Typing ordinary worker scope unavailable');
      const probe = createFriendsTypingStockPendingProbe({ storage: lease.store, profileId: lease.profileId,
        deviceId: scope.deviceId, interactiveOutbox: scope.interactiveOutbox, now });
      const pending = await probe(categories);
      const after = scopes();
      if (!after || after.deviceId !== scope.deviceId || after.interactiveOutbox !== scope.interactiveOutbox) {
        throw new Error('Typing ordinary worker scope changed');
      }
      return pending;
    } });
    const hooks = Object.freeze(Object.fromEntries(['text', 'interactive', 'file', 'receipt']
      .map(category => [category, scheduler.cover(category)])));
    lease.typingPriority = { scheduler, hooks, scopes };
  }

  function closeStore(store) {
    if (store) {
      closure = closure.then(() => runOutsideWriter(() => store.close())).catch(() => { failed = true; });
    }
    return closure;
  }

  function retireCurrentStore() {
    const lease = current;
    lease?.typingPriority?.scheduler.close();
    current = undefined;
    for (const lifecycle of [lease?.outbox, lease?.fileOutbox, lease?.interactiveOutbox]) {
      if (!lifecycle) continue;
      const { controller, ready, worker } = lifecycle;
      controller.abort();
      const stopped = worker?.stop();
      closure = closure.then(async () => {
        await ready;
        await stopped;
      }).catch(() => { failed = true; });
    }
    if (lease?.inbox) {
      const { controller, ready, worker } = lease.inbox;
      controller.abort();
      const stopped = worker?.stop();
      closure = closure.then(async () => {
        try {
          await ready;
          await lease.inbox.unsubscribe?.();
        } finally {
          await stopped;
        }
      }).catch(() => { failed = true; });
    }
    if (lease?.requestJobs?.size) {
      const jobs = [...lease.requestJobs];
      for (const job of jobs) job.controller.abort();
      closure = closure.then(() => Promise.allSettled(jobs.map(job => job.task)));
    }
    lease?.firstContactOutbox?.stop();
    if (lease?.acceptedConsent) {
      const stopped = lease.acceptedConsent.stop();
      closure = closure.then(() => stopped);
    }
    if (lease?.mediaCleanup) {
      const { controller, running } = lease.mediaCleanup;
      controller.abort();
      closure = closure.then(() => running);
    }
    return closeStore(lease?.store);
  }

  function mediaCleanupEnabled(lease) {
    return typeof attachmentFiles?.directory === 'function' &&
      (typeof attachmentFiles.clean === 'function' || lease?.store instanceof DMTransactionalState);
  }

  function wakeMediaCleanup(lease, epoch) {
    if (!lease || !mediaCleanupEnabled(lease) || current !== lease || !allowed(epoch)) return;
    const job = lease.mediaCleanup ??= { controller: new AbortController(), pending: false };
    job.pending = true;
    if (job.running) return;

    const { signal } = job.controller;
    const { profileId, store } = lease;
    const requireCurrent = () => !signal.aborted && current === lease && allowed(epoch);
    async function requireIdentity() {
      if (!requireCurrent()) throw new Error('Friends media cleanup lease ended');
      const identity = await readIdentity();
      if (!requireCurrent() || identity?.profileId !== profileId) throw new Error('Friends media cleanup lease ended');
    }
    const storage = { transaction: callback => store.transaction(async tx => {
      await requireIdentity();
      const result = await callback(tx);
      await requireIdentity();
      return result;
    }) };
    job.running = runOutsideWriter(async () => {
      try {
        while (job.pending && requireCurrent()) {
          job.pending = false;
          await nextTurn(undefined, { signal });
          await requireIdentity();
          try {
            const process = attachmentFiles.clean ?? require('./friends-media-cleanup.cjs').processFriendsMediaDeletions;
            const result = await process({ storage, directory: attachmentFiles.directory(profileId), profileId,
              requireCurrent, signal, limit: 16 });
            if (result?.more === true && result.removed > 0) job.pending = true;
          } catch {
            // File and journal work can be retried on the next maintenance wake.
          }
        }
      } catch {
        // The foreground lease ended while maintenance was waiting.
      } finally {
        job.running = undefined;
      }
    });
  }

  function startOutbox(lease, epoch, lane = 'outbox') {
    const file = lane === 'fileOutbox';
    const interactive = lane === 'interactiveOutbox';
    const provider = interactive ? interactiveOutboxProvider() : messaging?.[lane];
    if (!provider || lease[lane] || (file && !attachmentWorkerEnabled())) return;
    const controller = new AbortController();
    const { signal } = controller;
    const lifecycle = { controller, transmissions: new Set() };
    lease[lane] = lifecycle;
    const { profileId, store } = lease;
    const mayProceed = () => !signal.aborted && current === lease && allowed(epoch);

    async function requireIdentity() {
      if (!mayProceed()) throw new Error('Friends delivery lease ended');
      const identity = await readIdentity();
      if (!mayProceed() || identity?.profileId !== profileId) {
        controller.abort();
        throw new Error('Friends delivery lease ended');
      }
    }

    lifecycle.ready = (async () => {
      await requireIdentity();
      const deviceId = await provider.getDeviceId({ profileId, signal });
      if (!mayProceed() || typeof deviceId !== 'string' || !profilePattern.test(deviceId)) return;
      await requireIdentity();
      lifecycle.deviceId = deviceId;
      const scoped = source => ({ transaction: (callback, beforeCommit) => source.transaction(async tx => {
        await requireIdentity();
        const result = await callback(tx);
        await requireIdentity();
        beforeCommit?.();
        return result;
      }, beforeCommit) });
      const storage = scoped(store);
      if ((file || interactive) && typeof store.delivery === 'function') {
        storage.delivery = bind => {
          if (!mayProceed()) throw new Error('Friends delivery lease ended');
          return scoped(store.delivery(bind));
        };
      }
      const workerOptions = { local: { profileId, deviceId }, mayProceed, now,
        storage, ordinaryPriority: priority(interactive ? 'interactive' : file ? 'file' : 'text'),
        ...(!file && !interactive && onTextOutboxAttempt && { onAttempt: onTextOutboxAttempt }),
        ...(!interactive && { onTransmit(attempt) {
          if (!mayProceed()) return;
          const relevant = () => mayProceed() && deliverySlot?.profileId === profileId &&
            deliverySlot.peerId === attempt.peerId && deliverySlot.pairRevision === attempt.pairRevision;
          const announce = () => {
            if (onTimelineChanged && relevant()) void Promise.resolve().then(() => {
              if (relevant()) return onTimelineChanged();
            }).catch(() => {});
          };
          lifecycle.transmissions.add(attempt);
          announce();
          return () => { if (lifecycle.transmissions.delete(attempt)) announce(); };
        } }),
        async resolveRoute(address, operationSignal) {
          if (file) return null;
          await requireIdentity();
          const route = await provider.resolveRoute(address, operationSignal, { storage, requireCurrent: mayProceed });
          await requireIdentity();
          return route;
        },
        ...(file && { async processPage(scope) {
          try {
            return await processFriendsFileOutboxPage({
              ...scope, directory: attachmentFiles.directory(profileId),
              ...(onFileOutboxAttempt && { diagnose: onFileOutboxAttempt }),
              observeGalleryDelivery: (intent, outcome, currentTargets) => {
                const requireCurrent = () => mayProceed() && (!currentTargets || currentTargets() === true);
                return storage.transaction(async tx => {
                  if (!requireCurrent() || await readFileIntentPairState(tx, storage, profileId, intent.peerId,
                    intent.pairRevision, now()) !== 'current') return null;
                  return observeDMOutgoingGalleryDelivery(tx, { ...intent, profileId, outcome, requireCurrent });
                }, () => { if (!requireCurrent()) throw new RequestActionRevoked(); });
              },
              async resolveTargets(request) {
                await requireIdentity();
                request.signal?.throwIfAborted();
                if (request.gallery && typeof provider.withGalleryAudience === 'function') {
                  let status;
                  try {
                    status = await provider.withGalleryAudience({ storage, profileId, peerId: request.peerId,
                      expectedPairRevision: request.pairRevision, signal: request.signal, requireCurrent: mayProceed }, roster => {
                      const requireCurrent = () => mayProceed() && !request.signal?.aborted && roster.requireCurrent() === true;
                      return storage.transaction(async tx => {
                        if (roster.localDeviceId !== deviceId || !requireCurrent() || await roster.verifyPair(tx) !== true) return null;
                        return observeDMOutgoingGalleryDelivery(tx, { ...request, profileId, outcome: 'verify-audience',
                          deviceIds: roster.deviceIds, requireCurrent });
                      }, () => { if (!requireCurrent()) throw new RequestActionRevoked(); });
                    });
                  } catch (error) {
                    try { onFileOutboxAttempt?.('audience', error?.code ?? error?.name ?? 'unknown'); } catch {}
                    throw error;
                  }
                  if (status === 'audience-changed') return null;
                }
                let targets;
                try {
                  targets = await provider.resolveTargets({ ...request, storage, requireCurrent: mayProceed });
                } catch (error) {
                  try { onFileOutboxAttempt?.('targets', error?.code ?? error?.name ?? 'unknown'); } catch {}
                  throw error;
                }
                request.signal?.throwIfAborted();
                await requireIdentity();
                return targets;
              },
            });
          } catch (error) {
            try { onFileOutboxAttempt?.('page', error?.code ?? error?.name ?? 'unknown'); } catch {}
            throw error;
          }
        } }),
      };
      if (interactive) {
        const { pageLimit } = provider;
        const outbox = await provider.openOutbox({ storage, profileId, deviceId, requireCurrent: mayProceed, signal });
        await requireIdentity();
        lifecycle.storage = storage;
        lifecycle.worker = createRelayInteractiveOutboxWorker({ ...workerOptions, outbox, pageLimit });
        lifecycle.outbox = outbox;
      } else lifecycle.worker = createRelayOutboxWorker(workerOptions);
    })().catch(error => {
      if (file) try { onFileOutboxAttempt?.('startup', error?.code ?? error?.name ?? 'unknown'); } catch {}
    }).finally(() => {
      if (!lifecycle.worker && lease[lane] === lifecycle) lease[lane] = undefined;
    });
  }

  function startInbox(lease, epoch) {
    const provider = messaging?.inbox;
    if (!provider || lease.inbox) return;
    const controller = new AbortController();
    const { signal } = controller;
    const lifecycle = { controller };
    lease.inbox = lifecycle;
    const { profileId, store } = lease;
    const mayRead = () => !signal.aborted && current === lease && allowed(epoch);
    const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });

    async function requireIdentity() {
      if (!mayRead()) throw new Error('Friends inbox lease ended');
      const identity = await readIdentity();
      if (!mayRead() || identity?.profileId !== profileId) {
        controller.abort();
        // This can run from inside a route. Ask the worker to stop without
        // joining the route from itself. The store retirement joins it.
        void lifecycle.worker?.stop();
        throw new Error('Friends inbox lease ended');
      }
    }

    lifecycle.ready = (async () => {
      await requireIdentity();
      const deviceId = await provider.getDeviceId({ profileId, signal });
      await requireIdentity();
      if (typeof deviceId !== 'string' || !profilePattern.test(deviceId)) throw new Error('Friends inbox device unavailable');
      lifecycle.deviceId = deviceId;
      lifecycle.worker = createRelayInboxWorker({ local: { profileId, deviceId }, mayRead,
        ...(onFileInboxAttempt && { onSelectedAttempt: onFileInboxAttempt }),
        onTextCommitted(kind, notification) {
          if (kind === 'friends-typing-control') {
            if (mayRead() && typeof onTypingControl === 'function' &&
                notification?.peerId && notification?.peerDeviceId) {
              void Promise.resolve().then(() => {
                if (mayRead()) return onTypingControl(notification);
              }).catch(() => {});
            }
            return;
          }
          if (kind === 'friends-lifecycle-challenge' || kind === 'friends-lifecycle-response') {
            if (mayRead()) lease.acceptedConsent?.wake();
            return;
          }
          if (kind === 'friends-relay-route-proposal') {
            const port = messaging?.relayCandidates;
            if (notification && typeof port?.proposalReceived === 'function' && mayRead()) {
              const { peerId, peerDeviceId } = notification;
              void runRequestJob(lease, epoch, ({ store: storage, requireCurrent, signal }) =>
                port.proposalReceived({ storage, profileId, deviceId, peerId, peerDeviceId, requireCurrent, signal })).catch(() => {});
            }
            return;
          }
          if (kind === 'friends-contact-presence') {
            if (mayRead() && onTimelineChanged) void Promise.resolve().then(() => {
              if (mayRead()) return onTimelineChanged();
            }).catch(() => {});
            return;
          }
          const readReceipt = kind === 'friends-read-receipt';
          if (!readReceipt && mayRead() && acceptedConsentProvider()?.recoverSiblingReceipts === true) lease.acceptedConsent?.wake();
          if ((readReceipt || kind === 'friends-interactive' || kind === 'friends-file-announced' || kind === 'friends-file-stored' ||
              kind === 'friends-text-mutation' || kind === 'friends-shared-pin' || kind === 'friends-device-receipt') &&
              mayRead() && onTimelineChanged) void Promise.resolve().then(() => {
            if (mayRead()) return onTimelineChanged();
          }).catch(() => {});
          if (!readReceipt && mayRead() && onBadgeChanged) void Promise.resolve().then(() => {
            if (mayRead()) return onBadgeChanged();
          }).catch(() => {});
          if (notification && mayRead() && onNotificationCandidate) void Promise.resolve().then(async () => {
            const target = { profileId, ...notification };
            const policy = await readNotificationTargetFromLease(lease, target, mayRead);
            if (policy && mayRead()) await onNotificationCandidate(target, policy);
          }).catch(() => {});
        },
        async resolvePeer(address, operationSignal, fetchSignalIdentity, route, envelopeId) {
          const peerId = address.senderProfileId;
          const requireCurrent = () => mayRead() && !operationSignal.aborted;
          async function requireProfile() {
            operationSignal.throwIfAborted();
            await requireIdentity();
            operationSignal.throwIfAborted();
          }
          await requireProfile();
          const pair = await store.transaction(tx => readCurrentFriend(tx, pairs, profileId, peerId));
          await requireProfile();
          if (!pair) return null;
          const scopedStores = new WeakSet();
          let verifyPeer;
          let withPeerLease;
          let beforePeerCommit;
          async function checkPeer() {
            if (!verifyPeer || await verifyPeer() !== true) throw new Error('Friends inbox peer revoked');
          }
          async function withPeer(work) {
            if (!withPeerLease) return work();
            let entered = false;
            const result = await withPeerLease(() => {
              entered = true;
              return work();
            });
            if (!entered) throw new Error('Friends inbox peer revoked');
            return result;
          }
          function scope(source, receiving = false) {
            const scoped = Object.freeze({ async transaction(callback, beforeCommit) {
              if (receiving && !verifyPeer) throw new Error('Friends inbox peer not verified');
              const transact = () => source.transaction(async tx => {
                await requireProfile();
                const currentPair = await readCurrentFriend(tx, pairs, profileId, peerId);
                if (currentPair?.revision !== pair.revision) throw new Error('Friends inbox pair changed');
                if (receiving) await checkPeer();
                const result = await callback(tx);
                if (receiving) await checkPeer();
                await requireProfile();
                return result;
              }, () => {
                if (!requireCurrent()) throw new Error('Friends inbox lease ended');
                if (receiving) beforePeerCommit?.();
                beforeCommit?.();
              });
              return receiving ? withPeer(transact) : transact();
            } });
            scopedStores.add(scoped);
            return scoped;
          }
          const lookup = scope(store);
          const peer = await provider.resolvePeer({ address, route, envelopeId, signal: operationSignal, requireCurrent,
            storageIdentity: store,
            store: Object.freeze({ ...lookup,
              ...(typeof store.delivery === 'function' && { delivery: bind => scope(store.delivery(bind), true) }),
            }),
            fetchSignalIdentity: requirePeer => fetchSignalIdentity(undefined, work => lookup.transaction(async () => {
              if (requirePeer && await requirePeer() !== true) throw new Error('Friends inbox peer revoked');
              work();
            })),
          });
          if (!scopedStores.has(peer?.storage) || typeof peer.requireCurrent !== 'function') return null;
          // The trusted provider checks its in-memory route/roster lease. It
          // must not reenter the protected writer or perform a network call.
          verifyPeer = peer.requireCurrent.bind(peer);
          if (typeof peer.withCurrent === 'function') withPeerLease = peer.withCurrent.bind(peer);
          if (typeof peer.beforeCommit === 'function') beforePeerCommit = peer.beforeCommit.bind(peer);
          const file = peer.attachment;
          const attachment = file && typeof file.mayReceive === 'function' ? Object.freeze({
            directory: file.directory,
            originAuthorization: file.originAuthorization,
            recipientAuthorization: file.recipientAuthorization,
            routeRevision: file.routeRevision,
            ...(typeof file.supportsPreview === 'function' && { async supportsPreview(address, reference, tx) {
              return requireCurrent() && await file.supportsPreview(address, reference, tx) === true && requireCurrent();
            } }),
            ...(file.deferOriginals === true ? { async shouldDownload(tx, input) {
              return typeof tx.isIncomingFileDownloadRequested === 'function' && await tx.isIncomingFileDownloadRequested({
                ...input, pairRevision: pair.revision, friendSinceMs: pair.friendSinceMs, nowMs: now(),
              }) === true;
            } } : typeof file.shouldDownload === 'function' && { shouldDownload: file.shouldDownload.bind(file) }),
            mayReceive: () => requireCurrent() && file.mayReceive() === true,
          }) : undefined;
          const events = peer.interactive;
          const interactive = events && typeof events.stage === 'function' && typeof events.retry === 'function' ? Object.freeze({
            stage: events.stage.bind(events),
            retry: events.retry.bind(events),
            ...(events.receipts === true && { receipts: true }),
          }) : undefined;
          const metadata = peer.profile;
          const profile = metadata && typeof metadata.stage === 'function' && typeof metadata.retry === 'function' &&
            typeof metadata.isEstablishedPacket === 'function' ? Object.freeze({
              stage: metadata.stage.bind(metadata), retry: metadata.retry.bind(metadata),
              isEstablishedPacket: metadata.isEstablishedPacket.bind(metadata),
            }) : undefined;
          const recoveryAuthorization = file?.recoveryOriginAuthorization;
          const fileRecovery = attachment && profilePattern.test(recoveryAuthorization ?? '') && attachmentWorkerEnabled() ? {
            async apply(request, verifyPacket) {
              const original = request?.address;
              if (original?.senderProfileId !== profileId || original.senderDeviceId !== deviceId ||
                  original.recipientProfileId !== peerId || original.recipientDeviceId !== address.senderDeviceId ||
                  typeof verifyPacket !== 'function') throw new Error('Friends file recovery peer mismatch');
              const requireRecovery = () => { verifyPacket(); return attachment.mayReceive(); };
              const result = await queueFriendsFileRecovery({ storage: peer.storage, directory: attachment.directory,
                address: original, messageId: request.messageId, manifestDigest: request.manifestDigest,
                originAuthorization: recoveryAuthorization, expectedPairRevision: pair.revision,
                requireCurrent: requireRecovery, signal: operationSignal, now,
                ordinaryPriority: priority('file') });
              if (requireRecovery() && ['busy', 'queued', 'already-queued'].includes(result.status)) lease.fileOutbox?.worker?.wake();
              return result;
            },
          } : undefined;
          return { storage: peer.storage, receiptRoute: peer.receiptRoute, receiptRouteRevision: peer.receiptRouteRevision,
            ...(peer.temporary && { temporary: peer.temporary, requireCurrent: () => requireCurrent() && peer.requireCurrent() === true }),
            ...(peer.tracksIncomingTextRead === true && { readReceiptFriendSinceMs: pair.friendSinceMs }),
            ...(onNotificationCandidate && { notificationPair: { friendSinceMs: pair.friendSinceMs, pairRevision: pair.revision } }),
            ...(typeof peer.isEstablishedPacket === 'function' && { isEstablishedPacket: peer.isEstablishedPacket.bind(peer) }),
            ...(typeof peer.release === 'function' && { release: peer.release.bind(peer) }),
            ...(attachment && { attachment }),
            ...(interactive && { interactive }),
            ...(profile && { profile }),
            ...(peer.routeProposal && { routeProposal: peer.routeProposal }),
            ...(peer.temporaryRendezvous && { temporaryRendezvous: peer.temporaryRendezvous }),
            ...(peer.lifecycleOrigin && { lifecycleOrigin: peer.lifecycleOrigin }),
            ...(peer.lifecycleChallenge && { lifecycleChallenge: peer.lifecycleChallenge }),
            ...(peer.lifecycleResponse && { lifecycleResponse: peer.lifecycleResponse }),
            ...(peer.lifecycleEvidence && { lifecycleEvidence: peer.lifecycleEvidence }),
            ...(peer.textMutation && { textMutation: peer.textMutation }),
            ...(peer.sharedPin?.friendSinceMs === pair.friendSinceMs && { sharedPin: peer.sharedPin }),
            ...(fileRecovery && { fileRecovery }),
            withCurrent: work => withPeer(() => lookup.transaction(async () => {
              await checkPeer();
              work();
            })),
          };
        },
      });
      lifecycle.unsubscribe = await provider.subscribeRoutes({ profileId, deviceId, storage: store, signal, requireCurrent: mayRead,
        replaceRoutes: routes => mayRead() && lifecycle.worker.replaceRoutes(routes) });
      if (typeof lifecycle.unsubscribe !== 'function') throw new Error('Friends inbox subscription unavailable');
    })().catch(async () => {
      controller.abort();
      await lifecycle.worker?.stop();
      if (lease.inbox === lifecycle && current === lease) lease.inbox = undefined;
    });
  }

  function discardPendingDraft() {
    const pending = pendingDraft;
    pendingDraft = undefined;
    pending?.resolve({ status: 'locked' });
  }

  function revokeSend() {
    sendSlot?.alternateInvitations?.receiver.invalidate();
    sendSlot = undefined;
    alternateDeviceTokens.clear();
    const controller = sending;
    sending = undefined;
    controller?.abort();
  }

  function clearRelayDiagnostics() {
    relayDiagnosticsSlot?.controller?.abort();
    relayDiagnosticsSlot = undefined;
  }

  function clearRelayCandidates(peerId) {
    for (const [token, item] of relayCandidateTokens) {
      if (peerId === undefined || item.peerId === peerId) relayCandidateTokens.delete(token);
    }
    if (relayCandidateOperation && (peerId === undefined || relayCandidateOperation.peerId === peerId)) {
      relayCandidateOperation.controller.abort();
      relayCandidateOperation = undefined;
    }
  }

  function revoke(preserveGallery = false) {
    revision++;
    autoRouteSuccesses.clear();
    cursors.clear();
    searchCursors.clear();
    bookmarkCursors.clear();
    readTokens.clear();
    draftTokens.clear();
    clearLinkPreviewDraft();
    relationshipTokens.clear();
    requestTokens.clear();
    localRequestTokens.clear();
    discardPendingDraft();
    revokeSend();
    clearRelayDiagnostics();
    clearRelayCandidates();
    attachmentSlot = undefined;
    if (!preserveGallery) void attachmentFiles?.galleryDraft?.clear();
    attachmentTransfer?.abort();
    clearThumbnailAudience();
    deliverySlot = undefined;
    return retireCurrentStore();
  }

  async function invalidate({ preserveGallery = false } = {}) {
    const pending = active?.task;
    await revoke(preserveGallery);
    await pending;
    await closure;
  }

  function foreground() {
    try { return mayRead() === true; } catch { return false; }
  }

  function allowed(epoch) {
    return !ended && !failed && epoch === revision && foreground();
  }

  function revokedStatus(epoch = revision) {
    if (epoch === revision) void revoke();
    return { status: ended || failed ? 'unavailable' : 'locked' };
  }

  async function readCurrentFriend(tx, pairs, profileId, peerId) {
    const snapshot = await pairs.readPairFromTransaction(tx, profileId, peerId);
    const readAt = now();
    if (!Number.isSafeInteger(readAt) || readAt <= 0) throw new Error('Invalid Friends clock');
    const pair = snapshot?.pair;
    if (!pair || pair.blocked || pair.friendSinceMs === null || pair.changedAtMs > readAt) return null;
    return pair;
  }

  function updateFriend(store, profileId, peerId, epoch, update, beforeCommit) {
    if (peerId === profileId) return { status: 'invalid-request' };
    const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
    return store.transaction(async tx => {
      if (!allowed(epoch)) return { status: 'locked' };
      const pair = await readCurrentFriend(tx, pairs, profileId, peerId);
      if (!pair) return { status: 'none' };
      const confirmed = await readIdentity();
      if (!allowed(epoch) || confirmed?.profileId !== profileId) return { status: 'locked' };
      const result = await update(tx, pairs, pair);
      await verifyBeforeCommit(profileId, epoch);
      beforeCommit?.();
      return result;
    }, beforeCommit);
  }

  async function verifyBeforeCommit(profileId, epoch) {
    const beforeCommit = await readIdentity();
    if (!allowed(epoch) || beforeCommit?.profileId !== profileId) {
      throw Object.assign(new Error('Friends update revoked'), { code: 'FRIENDS_UPDATE_REVOKED' });
    }
  }

  async function acquireAttachmentStore(epoch, expectedProfileId, operation = 'attachment-store') {
    while (active && allowed(epoch)) await active.task;
    if (!allowed(epoch)) throw new AttachmentActionStopped(ended || failed ? 'unavailable' : 'locked');
    const result = await startRead({ cursor: null, expectedProfileId }, epoch, operation);
    if (result.status === operation) return result.lease;
    throw new AttachmentActionStopped(result.status === 'locked' ? 'locked' : 'unavailable');
  }

  function clearLinkPreviewDraft() {
    linkPreviewDraftToken = undefined;
    linkPreviewRequest?.controller.abort();
  }

  async function prepareLinkPreview(input, documentIsCurrent) {
    const request = readLinkPreviewRequest(input);
    if (!request || typeof fetchLinkPreview !== 'function' || typeof documentIsCurrent !== 'function' || linkPreviewRequest) {
      return { status: 'unavailable' };
    }
    const binding = draftTokens.get(request.token);
    if (!binding || binding.peerId !== request.peerId || linkPreviewDraftToken !== request.token) return { status: 'unavailable' };
    const epoch = revision;
    const controller = new AbortController();
    const scope = { ...request, controller };
    linkPreviewRequest = scope;
    const live = () => !controller.signal.aborted && allowed(epoch) && validAttachmentDocument(documentIsCurrent) &&
      linkPreviewDraftToken === request.token && draftTokens.get(request.token) === binding;
    try {
      if (!live()) return { status: 'locked' };
      const lease = await acquireAttachmentStore(epoch, binding.profileId);
      const pairs = new FriendsPairStore({ storage: lease.store, localProfileId: binding.profileId });
      async function ownDraftIsCurrent() {
        if (!live() || current !== lease || (await readIdentity())?.profileId !== binding.profileId) return false;
        const same = await lease.store.transaction(async tx => {
          if (!live()) return false;
          const pair = await readCurrentFriend(tx, pairs, binding.profileId, binding.peerId);
          if (!pair || pair.friendSinceMs !== binding.friendSinceMs) return false;
          return await pairs.readDraftFromTransaction(tx, binding.profileId, binding.peerId, binding.friendSinceMs) === request.text;
        });
        return same && current === lease && (await readIdentity())?.profileId === binding.profileId && live();
      }
      if (!await ownDraftIsCurrent()) return { status: live() ? 'unavailable' : 'locked' };
      const preview = await fetchLinkPreview(request.href, { explicit: true, signal: controller.signal });
      if (!await ownDraftIsCurrent()) return { status: live() ? 'unavailable' : 'locked' };
      const text = appendFriendsDraftLinkPreview(request.text, request.href, preview);
      if (!live()) return { status: 'locked' };
      return text === null || !validDraftText(text) ? { status: 'none' } : { status: 'ready', text };
    } catch {
      return { status: live() ? 'unavailable' : 'locked' };
    } finally {
      if (linkPreviewRequest === scope) linkPreviewRequest = undefined;
    }
  }

  function validAttachmentDocument(confirm) {
    try { return confirm() === true; } catch { return false; }
  }

  function runAttachmentAction(selection, confirmDocument, enabled, work) {
    const thumbnail = selection?.thumbnail === true;
    if (!selection || !enabled || typeof confirmDocument !== 'function' || attachmentAction ||
        (thumbnail && thumbnailAction) || ended || failed) {
      return Promise.resolve({ status: 'unavailable' });
    }
    if (thumbnail) thumbnailAction = true;
    else {
      attachmentAction = true;
      thumbnailTransfer?.abort(thumbnailSuperseded);
    }
    return work(selection, () => validAttachmentDocument(confirmDocument)).finally(() => {
      if (thumbnail) thumbnailAction = false;
      else attachmentAction = false;
    });
  }

  function saveAttachment(input, confirmDocument) {
    return runAttachmentAction(readAttachmentSelection(input, ['messageId']), confirmDocument,
      Boolean(attachmentFiles), saveAttachmentFromHistory);
  }

  function requestAttachmentDownload(input, confirmDocument) {
    return runAttachmentAction(readAttachmentDownloadSelection(input), confirmDocument,
      Boolean(messaging?.inbox), async ({ peerId, messageId, recover }, documentIsCurrent) => {
        const epoch = revision;
        const scope = deliverySlot;
        let lease;
        const live = () => allowed(epoch) && documentIsCurrent() && deliverySlot === scope && (!lease || lease === current);
        try {
          if (!live()) return { status: 'locked' };
          if (scope?.peerId !== peerId) return { status: 'none' };
          if (scope.temporaryTextOnly) return { status: 'unavailable' };
          lease = await acquireAttachmentStore(epoch, scope.profileId);
          if (!live()) return { status: 'locked' };
          const { profileId, store } = lease;
          const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
          if (recover) return await requestExpiredAttachment(lease, epoch, scope, { peerId, messageId }, live);
          const { status, selected } = await store.transaction(async tx => {
            const pair = await readCurrentFriend(tx, pairs, profileId, peerId);
            if (!pair || pair.revision !== scope.pairRevision || pair.friendSinceMs !== scope.friendSinceMs) return { status: 'none' };
            if (!live()) throw new AttachmentActionStopped('locked');
            if (typeof tx.requestIncomingFileDownload !== 'function') return { status: 'unavailable' };
            const status = await tx.requestIncomingFileDownload({ profileId, peerId, messageId, pairRevision: pair.revision,
              friendSinceMs: pair.friendSinceMs, nowMs: now() });
            const deviceId = lease.inbox?.deviceId;
            const selected = status === 'queued' && deviceId && typeof tx.readIncomingFileLocator === 'function' &&
              typeof tx.getIncomingFile === 'function'
              ? await readPendingDMIncomingFileTransfer(tx, { profileId, peerId, messageId, deviceId }) : undefined;
            await verifyBeforeCommit(profileId, epoch);
            if (!live()) throw new AttachmentActionStopped('locked');
            return { status, selected };
          }, () => { if (!live()) throw new AttachmentActionStopped('locked'); });
          if (!live()) return { status: 'locked' };
          if (status === 'queued') lease.inbox?.worker?.wake(selected);
          return { status };
        } catch (error) {
          if (error instanceof AttachmentActionStopped) return { status: error.status };
          return { status: live() ? 'unavailable' : 'locked' };
        }
      });
  }

  function canRequestAttachmentRecovery() {
    return typeof messaging?.stageFileRecovery === 'function' && typeof messaging?.outbox?.resolveRoute === 'function';
  }

  function requestExpiredAttachment(lease, epoch, scope, { peerId, messageId }, live) {
    if (!canRequestAttachmentRecovery() || !lease.inbox?.deviceId) return { status: 'unavailable' };
    const deviceId = lease.inbox.deviceId;
    return runRequestJob(lease, epoch, async ({ store, profileId, signal, requireCurrent }) => {
      const canProceed = () => live() && lease.inbox?.deviceId === deviceId && requireCurrent();
      const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
      const source = await store.transaction(async tx => {
        const pair = await readCurrentFriend(tx, pairs, profileId, peerId);
        if (!canProceed() || !pair || pair.revision !== scope.pairRevision || pair.friendSinceMs !== scope.friendSinceMs) return null;
        if (typeof tx.readIncomingFileLocator !== 'function' || typeof tx.getIncomingFile !== 'function') return null;
        return readExpiredDMIncomingFileRecoverySource(tx, { profileId, peerId, messageId, deviceId }, now());
      });
      if (!canProceed()) return { status: 'locked' };
      if (!source || typeof store.delivery !== 'function') return { status: 'none' };
      const result = await withOrdinaryPriority(priority('text'), () => messaging.stageFileRecovery({
        store, profileId, peerId, source, signal, expectedPairRevision: scope.pairRevision,
        friendSinceMs: scope.friendSinceMs, requireCurrent: canProceed }));
      if (!canProceed()) return { status: 'locked' };
      if (result?.status !== 'recovering' || !validReceivedAt(result.expiresAtMs)) return { status: 'unavailable' };
      lease.outbox?.worker?.wake();
      return { status: 'recovering', expiresAtMs: result.expiresAtMs };
    }, true);
  }

  async function withStoredAttachment(lease, selection, requireCurrent, use = record => record) {
    const { profileId, store } = lease;
    const { peerId, messageId, direction, thumbnail } = selection;
    const pairs = thumbnail ? new FriendsPairStore({ storage: store, localProfileId: profileId }) : null;
    const incoming = attachmentFiles.read ?? readStoredDMIncomingFile;
    const outgoing = attachmentFiles.readOutgoing ?? readStoredDMOutgoingFile;
    let deviceId;
    if (thumbnail && direction !== 'outgoing' && typeof readRelaySelectionDevice === 'function') {
      // The device credential gate must never be acquired from the protected writer.
      try {
        const device = await readRelaySelectionDevice(profileId);
        if (device?.profileId === profileId && typeof device.deviceId === 'string' && profilePattern.test(device.deviceId)) {
          deviceId = device.deviceId;
        }
      } catch { /* Local originals do not need a Relay device. */ }
    }
    return store.transaction(async tx => {
      if (!requireCurrent()) throw new AttachmentActionStopped('locked');
      const pair = pairs ? await readCurrentFriend(tx, pairs, profileId, peerId) : null;
      if (pairs && !pair) throw new AttachmentActionStopped('none');
      const query = { profileId, peerId, messageId };
      let record;
      if (deviceId && typeof tx.readIncomingFileLocator === 'function') {
        const presentation = await readStoredDMIncomingFilePresentation(tx, { ...query, deviceId });
        record = presentation?.thumbnail;
      }
      record ??= direction === 'outgoing' ? await outgoing(tx, { ...query, nowMs: now() }) : await incoming(tx, query);
      if (!record) {
        const archived = await tx.readImportedFriendsHistoryAttachment?.({ profileId, peerId, messageId, direction: direction ?? 'incoming' });
        if (archived) record = { manifest: archived.manifest, archivedSealed: archived.sealed };
      }
      if (!record && thumbnail) {
        const archivedPreview = await tx.readImportedFriendsHistoryPreview?.({ profileId, peerId, messageId,
          direction: direction ?? 'incoming' });
        if (archivedPreview) record = { preview: archivedPreview.preview };
      }
      const confirmed = await readIdentity();
      if (!requireCurrent() || confirmed?.profileId !== profileId) throw new AttachmentActionStopped('locked');
      if (!record) throw new AttachmentActionStopped('none');
      return use(pair ? { ...record, friendSinceMs: pair.friendSinceMs, pairRevision: pair.revision } : record);
    });
  }

  async function saveAttachmentFromHistory(selection, documentIsCurrent) {
    let controller;
    async function withAttachment(lease, epoch, signal, use) {
      const currentBeforeHandoff = () => !signal?.aborted && current === lease && allowed(epoch) && documentIsCurrent();
      return withStoredAttachment(lease, selection, currentBeforeHandoff, use);
    }
    async function precheck() {
      const epoch = revision;
      if (!documentIsCurrent()) throw new AttachmentActionStopped('locked');
      const lease = await acquireAttachmentStore(epoch);
      return withAttachment(lease, epoch, undefined, record => ({
        profileId: lease.profileId, name: record.manifest.file.originalName, stamp: attachmentStamp(record),
      }));
    }
    try {
      const selected = await precheck();
      if (!documentIsCurrent() || !foreground()) return { status: 'locked' };
      // Native Save As can blur the parent. Hold no store or foreground lease
      // while it runs, and never use its old history authorization afterward.
      const destination = await attachmentFiles.pick(selected.name);
      if (!documentIsCurrent()) return { status: 'locked' };
      if (destination === null) return { status: 'cancelled' };
      const epoch = revision;
      const lease = await acquireAttachmentStore(epoch, selected.profileId);
      controller = new AbortController();
      attachmentTransfer = controller;
      const { signal } = controller;
      const requireCurrent = () => !signal.aborted && current === lease && allowed(epoch) && documentIsCurrent();
      const verify = record => {
        if (attachmentStamp(record) !== selected.stamp) throw new AttachmentActionStopped('none');
        return record;
      };
      const { address, manifest, archivedSealed } = await withAttachment(lease, epoch, signal, verify);
      const sealed = archivedSealed === undefined ? undefined : Buffer.from(archivedSealed, 'base64url');
      let saved;
      try {
        saved = await attachmentFiles.save({ directory: attachmentFiles.directory(selected.profileId),
          address, manifest, destination, requireCurrent, signal, ...(sealed !== undefined && { sealed }),
          withCurrent: work => withAttachment(lease, epoch, signal, record => {
            verify(record);
            return work();
          }),
        });
      } finally {
        sealed?.fill(0);
      }
      return { status: saved === true ? 'saved' : 'unavailable' };
    } catch (error) {
      if (error instanceof AttachmentActionStopped) return { status: error.status };
      if (controller?.signal.aborted || !documentIsCurrent()) return { status: 'locked' };
      return { status: 'unavailable' };
    } finally {
      if (attachmentTransfer === controller) attachmentTransfer = undefined;
    }
  }

  function previewAttachment(input, confirmDocument) {
    const selection = readAttachmentPreviewSelection(input);
    const method = selection?.thumbnail ? 'thumbnail' : 'preview';
    const enabled = typeof attachmentFiles?.[method] === 'function' && typeof attachmentFiles.directory === 'function';
    return runAttachmentAction(selection, confirmDocument, enabled, previewAttachmentFromHistory);
  }

  async function previewAttachmentFromHistory(selection, documentIsCurrent) {
    const epoch = revision;
    const audience = selection.thumbnail ? thumbnailAudience : undefined;
    let controller;
    let preview;
    let handedOff = false;
    try {
      if (!documentIsCurrent()) return { status: 'locked' };
      if (selection.thumbnail && audience?.peerId !== selection.peerId) return { status: 'none' };
      const lease = await acquireAttachmentStore(epoch);
      if (selection.thumbnail && attachmentAction) return { status: 'unavailable' };
      if (audience && (thumbnailAudience !== audience || audience.profileId !== lease.profileId)) return { status: 'none' };
      controller = new AbortController();
      if (selection.thumbnail) thumbnailTransfer = controller;
      else attachmentTransfer = controller;
      const { signal } = controller;
      const requireCurrent = () => !signal.aborted && current === lease && allowed(epoch) && documentIsCurrent() &&
        (!audience || thumbnailAudience === audience);
      const stored = await withStoredAttachment(lease, selection, requireCurrent);
      if (audience && (audience.friendSinceMs !== stored.friendSinceMs || audience.pairRevision !== stored.pairRevision)) {
        return { status: 'none' };
      }
      const { address, manifest, archivedSealed, preview: receivedPreview } = stored;
      const originalStamp = attachmentStamp(stored);
      // Decryption and image validation do not hold the protected writer.
      const method = selection.thumbnail ? 'thumbnail' : 'preview';
      const sealed = archivedSealed === undefined ? undefined : Buffer.from(archivedSealed, 'base64url');
      try {
        if (receivedPreview) {
          // The verified descriptor supplies exact bounded JPEG bytes. Only
          // the sandboxed renderer decodes the image. No object is fetched.
          const bytes = new ArrayBuffer(receivedPreview.byteLength);
          preview = { mediaType: receivedPreview.mediaType, bytes };
          if (Buffer.from(bytes).write(receivedPreview.bytes, 'base64') !== receivedPreview.byteLength) return { status: 'none' };
        } else {
          preview = await attachmentFiles[method]({ directory: attachmentFiles.directory(lease.profileId),
            address, manifest, direction: selection.direction, requireCurrent, signal, ...(sealed !== undefined && { sealed }) });
        }
      } finally {
        sealed?.fill(0);
      }
      if (signal.reason === thumbnailSuperseded) return { status: 'unavailable' };
      if (!requireCurrent()) return { status: 'locked' };
      if (!validAttachmentPreview(preview, selection.thumbnail)) return { status: 'unavailable' };
      await withStoredAttachment(lease, selection, requireCurrent, record => {
        if (attachmentStamp(record) !== originalStamp) throw new AttachmentActionStopped('none');
      });
      if (!requireCurrent()) return { status: 'locked' };
      handedOff = true;
      return { status: 'ready', mediaType: preview.mediaType, bytes: preview.bytes, ...(preview.kind !== undefined && { kind: preview.kind }) };
    } catch (error) {
      if (controller?.signal.reason === thumbnailSuperseded) return { status: 'unavailable' };
      if (error instanceof AttachmentActionStopped) return { status: error.status };
      if (!allowed(epoch) || controller?.signal.aborted || !documentIsCurrent()) return { status: 'locked' };
      return { status: 'unavailable' };
    } finally {
      if (!handedOff) clearAttachmentPreview(preview);
      if (attachmentTransfer === controller) attachmentTransfer = undefined;
      if (thumbnailTransfer === controller) thumbnailTransfer = undefined;
    }
  }

  function attachmentQueueEnabled() {
    return typeof messaging?.fileOutbox?.authorizeLocal === 'function' && typeof attachmentFiles?.pickSource === 'function' &&
      typeof attachmentFiles.queue === 'function' && typeof attachmentFiles.directory === 'function';
  }

  function galleryQueueEnabled() {
    return attachmentQueueEnabled() && attachmentFiles.galleryDraft && typeof attachmentFiles.queueGallery === 'function';
  }

  function attachmentWorkerEnabled() {
    return typeof messaging?.fileOutbox?.getDeviceId === 'function' && typeof messaging.fileOutbox.resolveTargets === 'function' &&
      typeof attachmentFiles?.directory === 'function';
  }

  function interactiveOutboxProvider() {
    const provider = messaging?.interactiveOutbox;
    return provider && [provider.getDeviceId, provider.openOutbox, provider.resolveRoute].every(method => typeof method === 'function') &&
      Number.isSafeInteger(provider.pageLimit) && provider.pageLimit > 0 ? provider : null;
  }

  async function mutateInteractiveMessage(input, create) {
    const request = create ? readInteractiveCreation(input) : readInteractiveAction(input);
    if (!request) return { status: 'invalid-request' };
    const provider = interactiveOutboxProvider();
    if (!interactiveHistoryLimits || typeof provider?.resolveActionTargets !== 'function') return { status: 'unavailable' };
    const { token, peerId, ...mutation } = request;
    const epoch = revision;
    const lease = current;
    const slot = deliverySlot;
    if (!lease || !slot || slot.token !== token || slot.peerId !== peerId || slot.profileId !== lease.profileId) {
      return { status: 'invalid-request' };
    }
    if (slot.temporaryTextOnly) return { status: 'unavailable' };
    const lifecycle = lease.interactiveOutbox;
    if (!lifecycle || lifecycle.actionPending) return { status: 'busy' };
    const { signal } = lifecycle.controller;
    const requireCurrent = () => !signal.aborted && allowed(epoch) && current === lease && deliverySlot === slot;
    lifecycle.actionPending = true;
    try {
      await lifecycle.ready;
      if (!requireCurrent()) return { status: 'locked' };
      const method = create ? 'stageCreate' : 'stageAction';
      if (typeof lifecycle.outbox?.[method] !== 'function') return { status: 'unavailable' };
      const { profileId } = lease;
      const target = await provider.resolveActionTargets({ profileId, peerId, pairRevision: slot.pairRevision,
        friendSinceMs: slot.friendSinceMs, storage: lifecycle.storage, signal, requireCurrent });
      if (!requireCurrent()) return { status: 'locked' };
      if (!target) return { status: 'unavailable' };
      const result = await withOrdinaryPriority(priority('interactive'), () => lifecycle.outbox[method]({ peerId, ...mutation,
        expectedPairRevision: slot.pairRevision, targetDeviceIds: target.targetDeviceIds,
        expiresAtMs: target.expiresAtMs, requireCurrent }));
      const staged = result?.status === 'staged' || (create && result?.status === 'already-staged');
      if (staged && !signal.aborted) lifecycle.worker.wake();
      if (!requireCurrent()) return { status: 'locked' };
      if (!staged) return { status: 'unavailable' };
      if (result.historyChanged && onTimelineChanged) void Promise.resolve().then(() => {
        if (requireCurrent()) return onTimelineChanged();
      }).catch(() => {});
      return { status: 'queued' };
    } catch {
      return { status: requireCurrent() ? 'unavailable' : 'locked' };
    } finally {
      lifecycle.actionPending = false;
    }
  }

  function clearThumbnailAudience() {
    thumbnailAudience = undefined;
    thumbnailTransfer?.abort();
  }

  function clearAttachmentAudience() {
    clearThumbnailAudience();
    attachmentAudience?.galleryController?.abort();
    attachmentAudience = undefined;
    attachmentSlot = undefined;
  }

  function issueAttachmentToken(profileId, peerId, friendSinceMs, pairRevision) {
    if (!attachmentQueueEnabled()) return undefined;
    if (attachmentAudience?.profileId !== profileId || attachmentAudience.peerId !== peerId ||
        attachmentAudience.friendSinceMs !== friendSinceMs || attachmentAudience.pairRevision !== pairRevision) {
      clearAttachmentAudience();
      attachmentAudience = { profileId, peerId, friendSinceMs, pairRevision, ...(galleryQueueEnabled() && {
        galleryController: new AbortController(), galleryGeneration: ++attachmentAudienceGeneration,
      }) };
    }
    const token = randomBytes(16).toString('hex');
    attachmentSlot = { audience: attachmentAudience, token };
    return token;
  }

  function queueAttachment(input, confirmDocument) {
    return runAttachmentAction(readAttachmentSelection(input, ['token']), confirmDocument,
      attachmentQueueEnabled(), queueOutgoingAttachment);
  }

  function queueVoiceAttachment(input, confirmDocument) {
    return runAttachmentAction(readVoiceAttachmentSelection(input), confirmDocument,
      attachmentQueueEnabled() && typeof attachmentFiles.queueVoice === 'function', queueOutgoingAttachment);
  }

  async function galleryAction(action, input, document) {
    const request = readGalleryAction(input, action);
    if (!request || !galleryQueueEnabled() || typeof document?.confirm !== 'function' ||
        (action === 'paste' && typeof attachmentFiles.queueSelected !== 'function')) return { status: 'unavailable' };
    const slot = attachmentSlot;
    const audience = slot?.audience;
    if (!audience?.galleryController || slot.token !== request.token || audience.peerId !== request.peerId) return { status: 'unavailable' };
    if (!document.confirm() || !foreground()) return { status: 'locked' };
    const owner = audience.galleryDocument;
    if (owner && (owner.window !== document.window || owner.document !== document.document)) {
      return { status: action === 'get' ? 'none' : 'unavailable' };
    }
    if (action === 'close' && (!request.discard || !attachmentFiles.persistGalleryDraft)) {
      if (owner) clearAttachmentAudience();
      return { status: 'cancelled' };
    }
    if (action === 'select' || action === 'paste' || attachmentFiles.persistGalleryDraft && action === 'get') {
      audience.galleryDocument ??= { window: document.window, document: document.document };
    }
    let pickerEntered = false;
    let pasteRetained = false;
    const draft = attachmentFiles.galleryDraft;
    const signal = audience.galleryController.signal;
    const isCurrent = () => !signal.aborted && !ended && !failed && attachmentAudience === audience &&
      (attachmentSlot === slot || pickerEntered || pasteRetained) && document.confirm();
    const scope = { window: document.window, document: document.document, generation: audience.galleryGeneration,
      profileId: audience.profileId, peerId: audience.peerId, friendSinceMs: audience.friendSinceMs, pairRevision: audience.pairRevision,
      signal, isCurrent, isForeground: foreground };
    async function checkPair() {
      const epoch = revision;
      const lease = await acquireAttachmentStore(epoch, audience.profileId);
      await withinAttachmentPair(audience, lease, () => isCurrent() && current === lease && allowed(epoch), () => undefined);
      return { epoch, lease };
    }
    try {
      await checkPair();
      if (!isCurrent() || !foreground()) return { status: 'locked' };
      if (attachmentFiles.persistGalleryDraft) {
        const directory = attachmentFiles.directory(audience.profileId);
        const storage = { async transaction(use) {
          // A native picker may retire the original SQLCipher lease while
          // retaining its exact document and gallery audience.
          if (!isCurrent() || !foreground()) throw new AttachmentActionStopped('locked');
          const epoch = revision;
          const lease = await acquireAttachmentStore(epoch, audience.profileId);
          return withinAttachmentPair(audience, lease, () => isCurrent() && foreground() &&
            current === lease && allowed(epoch) && attachmentFiles.directory(audience.profileId) === directory, use);
        } };
        const pairs = new FriendsPairStore({ storage, localProfileId: audience.profileId });
        scope.persistence = { directory, storage, async isRetiredEpisode(tx, peerId, friendSinceMs) {
          // Only a protected, readable pair record can prove that a saved episode ended.
          try {
            const pair = (await pairs.readPairFromTransaction(tx, audience.profileId, peerId))?.pair;
            const at = now();
            return !!pair && Number.isSafeInteger(at) && pair.changedAtMs <= at && pair.closedThroughMs >= friendSinceMs;
          } catch { return false; }
        } };
      }
      if (action === 'close') {
        const result = await draft.discard(scope);
        if (result.status === 'cancelled' && attachmentAudience === audience) clearAttachmentAudience();
        return result;
      }
      if (action === 'get') return await draft.snapshot(scope);
      if (action === 'remove') return await draft.remove(scope, request.draftToken, request.attachmentId);
      if (action === 'cancel') return await draft.cancel(scope, request.draftToken);
      if (action === 'select' || action === 'paste') {
        // The native chooser can rotate the foreground attachment token. Its
        // original audience and document still own the in-progress selection.
        pickerEntered = action === 'select';
        const selected = action === 'paste' ? await draft.paste(scope, request.draftToken, request.files)
          : await draft.select(scope, request.draftToken);
        if (selected.status === 'selected') {
          try { await checkPair(); }
          catch (error) {
            if (attachmentAudience === audience) await draft.clear();
            throw error;
          }
          if (action === 'paste') pasteRetained = true;
          if (isCurrent() && foreground() && onTimelineChanged) void Promise.resolve().then(onTimelineChanged).catch(() => {});
        }
        return isCurrent() && foreground() ? selected : { status: 'locked' };
      }
      const sent = await draft.withSources(scope, request.draftToken, async ({ selections, requireCurrent, signal: sending, consumeDraft }) => {
        const { epoch, lease } = await checkPair();
        const mayProceed = () => requireCurrent() && current === lease && allowed(epoch);
        const single = selections.length === 1;
        if (single && (request.caption || typeof attachmentFiles.queueSelected !== 'function')) return { status: 'unavailable' };
        const work = single ? attachmentFiles.queueSelected : attachmentFiles.queueGallery;
        const result = await writeOutgoingAttachment(audience, lease, sending, mayProceed,
          work, { selections, consumeGalleryDraft: consumeDraft,
            ...(!single && { caption: request.caption, consumeDraftFriendSinceMs: audience.friendSinceMs }) });
        if (result?.status !== 'queued') return { status: 'unavailable' };
        lease.fileOutbox?.worker?.wake();
        return { status: 'queued' };
      });
      if (sent.status === 'queued' && onTimelineChanged) void Promise.resolve().then(onTimelineChanged).catch(() => {});
      return sent;
    } catch (error) {
      if (!isCurrent() || !foreground() || error instanceof AttachmentActionStopped && error.status === 'locked') return { status: 'locked' };
      return { status: 'unavailable' };
    }
  }

  function retryAttachment(input, confirmDocument) {
    return runAttachmentAction(readAttachmentSelection(input, ['messageId', 'token']), confirmDocument,
      attachmentQueueEnabled(), queueOutgoingAttachment);
  }

  function retryText(input, confirmDocument) {
    const request = readAttachmentSelection(input, ['messageId', 'token']);
    return changeOutgoingText(request, confirmDocument, messaging?.retryExpiredText);
  }

  async function restorePendingTextDraft(input, confirmDocument) {
    if (!input || typeof input !== 'object' || typeof input.draftToken !== 'string' || !cursorPattern.test(input.draftToken) ||
        Reflect.ownKeys(input).length !== 4 || !['peerId', 'messageId', 'token', 'draftToken'].every(field => Object.hasOwn(input, field))) {
      return { status: 'invalid-request' };
    }
    const { peerId, messageId, token, draftToken } = input;
    if (!readAttachmentSelection({ peerId, messageId, token }, ['messageId', 'token'])) return { status: 'invalid-request' };
    const scope = deliverySlot;
    const draft = draftTokens.get(draftToken);
    if (!scope || scope.peerId !== peerId || scope.token !== token || draft?.profileId !== scope.profileId ||
        draft?.peerId !== peerId || draft.friendSinceMs !== scope.friendSinceMs || linkPreviewDraftToken !== draftToken) {
      return { status: 'unavailable' };
    }
    const epoch = revision;
    const currentScope = () => allowed(epoch) && deliverySlot === scope && validAttachmentDocument(confirmDocument);
    if (!currentScope()) return { status: 'locked' };
    let lease;
    let fenced = false;
    try {
      lease = await acquireAttachmentStore(epoch, scope.profileId);
      return await runRequestJob(lease, epoch, async ({ store, profileId, requireCurrent, signal }) => {
        const live = () => profileId === scope.profileId && requireCurrent() && currentScope();
        if (!live()) return { status: 'locked' };
        const localDeviceId = await messaging?.outbox?.getDeviceId({ profileId, signal });
        if (!live()) return { status: 'locked' };
        if (typeof localDeviceId !== 'string' || !profilePattern.test(localDeviceId)) return { status: 'unavailable' };
        const { friendSinceMs, pairRevision, temporaryTextOnly } = scope;
        const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
        const availableDraftToken = () => draftTokens.get(draftToken) === draft && linkPreviewDraftToken === draftToken;
        let restoredText;
        const requireAction = () => {
          if (!live() || (!fenced && !availableDraftToken())) throw new RequestActionRevoked('locked');
        };
        const result = await store.transaction(async tx => {
          requireAction();
          const pair = await readCurrentFriend(tx, pairs, profileId, peerId);
          if (!pair || pair.friendSinceMs !== friendSinceMs || pair.revision !== pairRevision ||
              typeof tx.retirePendingOutgoingTextForDraft !== 'function') return { status: 'unavailable' };
          const intent = (await listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId, localDeviceId }))
            .find(item => item.messageId === messageId && item.peerProfileId === peerId);
          if (intent && (intent.friendSinceMs !== friendSinceMs || intent.pairRevision !== pairRevision ||
              (temporaryTextOnly && !intent.temporaryRoom))) {
            return { status: 'unavailable' };
          }
          const expiredOrigin = intent ? undefined : { localDeviceId, friendSinceMs, pairRevision };
          const origin = { profileId, peerId, messageId };
          const candidate = intent ? { text: intent.text, sentAtMs: intent.createdAtMs }
            : await tx.readExpiredUnstagedTextForDraft?.({ ...origin, ...expiredOrigin });
          if (!candidate) return { status: 'unavailable' };
          const { text, sentAtMs } = candidate;
          if (!await pairs.writeDraftFromTransaction(tx, profileId, peerId, friendSinceMs, text, { onlyIfEmpty: true })) {
            return { status: 'draft-exists' };
          }
          if (!await tx.retirePendingOutgoingTextForDraft({ ...origin, text, sentAtMs, expiredOrigin,
              temporaryRoom: Boolean(intent?.temporaryRoom) }) ||
              (intent && !await consumePendingFriendsTextFromTransaction(tx, { localProfileId: profileId, intent }))) {
            throw new RequestActionRevoked('unavailable');
          }
          restoredText = text;
          return { status: 'restored' };
        }, () => {
          requireAction();
          if (restoredText === undefined || fenced) return;
          // An autosave already waiting for the writer must recheck its old token.
          draftTokens.delete(draftToken);
          linkPreviewDraftToken = null;
          fenced = true;
        });
        if (result.status !== 'restored') return result;
        if (!live()) return { status: 'locked' };
        const newDraftToken = randomBytes(16).toString('hex');
        draftTokens.set(newDraftToken, draft);
        linkPreviewDraftToken = newDraftToken;
        if (relayDiagnosticsSlot?.token === draftToken) relayDiagnosticsSlot = { ...relayDiagnosticsSlot, token: newDraftToken };
        const key = profileId + '.' + peerId;
        if (sendIntents.get(key)?.messageId === messageId) sendIntents.delete(key);
        const sendToken = issueSendToken(profileId, peerId, friendSinceMs, pairRevision, true, temporaryTextOnly);
        if (onTimelineChanged) void Promise.resolve().then(() => { if (live()) return onTimelineChanged(); }).catch(() => {});
        return { status: 'restored', draft: restoredText, draftToken: newDraftToken, sendToken };
      });
    } catch (error) {
      // COMMIT can fail after the database changed. Keep the token fenced and reopen the store for the next read.
      if (fenced && current === lease) {
        if (deliverySlot === scope) revokeSend();
        await retireCurrentStore();
      }
      if (!currentScope()) return { status: 'locked' };
      if (fenced) return { status: 'reload-required' };
      return { status: error instanceof RequestActionRevoked && error.status === 'locked' ? 'locked' : 'unavailable' };
    }
  }

  function mutateText(input, confirmDocument) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) return { status: 'invalid-request' };
    const fields = ['peerId', 'messageId', 'token', 'action'];
    if (input.action === 'edit') fields.push('text');
    if (Reflect.ownKeys(input).length !== fields.length || !fields.every(field => Object.hasOwn(input, field))) {
      return { status: 'invalid-request' };
    }
    const selection = readAttachmentSelection({ peerId: input.peerId, messageId: input.messageId, token: input.token }, ['messageId', 'token']);
    if (!selection) return { status: 'invalid-request' };
    let change;
    try { change = readTextChange({ action: input.action, text: input.text, revision: 1 }); }
    catch { return { status: 'invalid-request' }; }
    return changeOutgoingText({ ...selection, action: change.action, text: change.text }, confirmDocument, messaging?.stageTextMutation);
  }

  function setSharedPin(input, confirmDocument) {
    if (!input || typeof input !== 'object' || Array.isArray(input) ||
        Reflect.ownKeys(input).length !== 5 || !['peerId', 'messageId', 'token', 'direction', 'pinned'].every(key => Object.hasOwn(input, key))) {
      return { status: 'invalid-request' };
    }
    const { direction, pinned } = input ?? {};
    const selection = readAttachmentSelection({ peerId: input.peerId, messageId: input.messageId, token: input.token }, ['messageId', 'token']);
    if (!selection || !['incoming', 'outgoing'].includes(direction) || typeof pinned !== 'boolean') return { status: 'invalid-request' };
    return changeOutgoingText({ ...selection, direction, pinned }, confirmDocument, messaging?.stageSharedPin);
  }

  async function readSharedPins(input, confirmDocument) {
    if (!input || typeof input !== 'object' || Array.isArray(input) || Reflect.ownKeys(input).length !== 3 ||
        !['peerId', 'token', 'messages'].every(key => Object.hasOwn(input, key))) return { status: 'invalid-request' };
    const selection = readAttachmentSelection({ peerId: input.peerId, token: input.token }, ['token']);
    const { messages } = input;
    if (!selection || !Array.isArray(messages) || messages.length > 64 || messages.some(message =>
      !message || typeof message !== 'object' || Reflect.ownKeys(message).length !== 2 || !Object.hasOwn(message, 'direction') ||
      !Object.hasOwn(message, 'messageId') || !['incoming', 'outgoing'].includes(message.direction) ||
      typeof message.messageId !== 'string' || !profilePattern.test(message.messageId))) return { status: 'invalid-request' };
    if (new Set(messages.map(message => message.direction + '.' + message.messageId)).size !== messages.length) return { status: 'invalid-request' };
    return withSharedPinRead(selection, confirmDocument, async ({ tx, room, live, readPinned }) => {
      const items = [];
      for (const { messageId, direction } of messages) {
        const pinned = await readPinned(tx, room, messageId, direction);
        if (!live()) return { status: 'locked' };
        if (pinned !== undefined) items.push({ messageId, direction, pinned });
      }
      return { status: 'ready', items };
    });
  }

  async function listSharedPins(input, confirmDocument) {
    if (!input || typeof input !== 'object' || Array.isArray(input) || Reflect.ownKeys(input).length !== 3 ||
        !['peerId', 'token', 'cursor'].every(key => Object.hasOwn(input, key)) ||
        (input.cursor !== null && (typeof input.cursor !== 'string' || !/^[0-9a-f]{32}$/.test(input.cursor)))) return { status: 'invalid-request' };
    const selection = readAttachmentSelection({ peerId: input.peerId, token: input.token }, ['token']);
    if (!selection) return { status: 'invalid-request' };
    return withSharedPinRead(selection, confirmDocument, async ({ tx, room, live, scope, readPinned }) => {
      if (typeof tx.readConversationTimeline !== 'function') return { status: 'unavailable' };
      const cursors = (scope.pinCursors ??= new Map());
      let cursor = input.cursor === null ? null : cursors.get(input.cursor);
      if (cursor === undefined) return { status: 'invalid-request' };
      const items = [];
      for (let scanned = 0; scanned < 4 && items.length < 25; scanned++) {
        const page = await tx.readConversationTimeline({ ...room, cursor, nowMs: now(), localOnly: true, mayRead: live });
        if (!live()) return { status: 'locked' };
        if (page === null) { cursor = null; break; }
        for (const { messageId, direction = 'incoming', text } of page.items) {
          const pinned = await readPinned(tx, room, messageId, direction);
          if (!live()) return { status: 'locked' };
          if (pinned === true) items.push({ messageId, direction, text });
        }
        // A pin reference is admitted only by the mixed timeline writer.
        // The older incoming-only history phases predate shared-pin anchors.
        const nextPhase = page.nextCursor?.phase;
        cursor = nextPhase === 'timeline' || nextPhase === 'chronological' ? page.nextCursor : null;
        if (cursor === null) break;
      }
      const nextCursor = cursor === null ? null : randomBytes(16).toString('hex');
      if (nextCursor !== null) {
        cursors.set(nextCursor, cursor);
        if (cursors.size > maxCursors) cursors.delete(cursors.keys().next().value);
      }
      return { status: 'ready', items, nextCursor };
    });
  }

  async function withSharedPinRead(selection, confirmDocument, work) {
    const scope = deliverySlot;
    if (!scope || scope.peerId !== selection.peerId || scope.token !== selection.token ||
        typeof confirmDocument !== 'function' || typeof messaging?.stageSharedPin !== 'function') return { status: 'unavailable' };
    const epoch = revision;
    const currentScope = () => allowed(epoch) && deliverySlot === scope && validAttachmentDocument(confirmDocument);
    if (!currentScope()) return { status: 'locked' };
    try {
      const { readSharedPinWinner } = require('./dm-shared-pin-state.cjs');
      async function readPinned(tx, room, messageId, direction) {
        const reference = { messageId, authorProfileId: direction === 'outgoing' ? room.profileId : room.peerId };
        if (await tx.readSharedPinTextReference?.({ ...room, ...reference }) !== 'ready') return undefined;
        const winner = await readSharedPinWinner(tx, room, reference);
        return winner?.pinned === true;
      }
      const lease = await acquireAttachmentStore(epoch, scope.profileId);
      return await runRequestJob(lease, epoch, async ({ store, profileId, requireCurrent, signal }) => {
        const live = () => profileId === scope.profileId && requireCurrent() && currentScope();
        if (!live()) return { status: 'locked' };
        const deviceId = await messaging.outbox?.getDeviceId({ profileId, signal });
        if (!live()) return { status: 'locked' };
        if (typeof deviceId !== 'string' || !profilePattern.test(deviceId)) return { status: 'unavailable' };
        const { peerId, friendSinceMs, pairRevision } = scope;
        const room = { profileId, peerId, deviceId, friendSinceMs };
        const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
        return store.transaction(async tx => {
          const pair = await readCurrentFriend(tx, pairs, profileId, peerId);
          if (!live()) return { status: 'locked' };
          if (!pair || pair.friendSinceMs !== friendSinceMs || pair.revision !== pairRevision) return { status: 'unavailable' };
          const page = await work({ tx, room, live, scope, readPinned });
          return live() ? page : { status: 'locked' };
        });
      }, true);
    } catch (error) {
      return { status: !currentScope() || error instanceof RequestActionRevoked ? 'locked' : 'unavailable' };
    }
  }

  async function changeOutgoingText(request, confirmDocument, stage) {
    if (!request) return { status: 'invalid-request' };
    const scope = deliverySlot;
    if (!scope || scope.temporaryTextOnly || scope.peerId !== request.peerId || scope.token !== request.token ||
        typeof confirmDocument !== 'function' || typeof stage !== 'function') return { status: 'unavailable' };
    const epoch = revision;
    const currentScope = () => allowed(epoch) && deliverySlot === scope && validAttachmentDocument(confirmDocument);
    if (!currentScope()) return { status: 'locked' };
    try {
      const lease = await acquireAttachmentStore(epoch, scope.profileId);
      return await runRequestJob(lease, epoch, async ({ store, profileId, requireCurrent, signal }) => {
        const currentText = () => profileId === scope.profileId && requireCurrent() && currentScope();
        if (!currentText()) return { status: 'locked' };
        const result = await withOrdinaryPriority(priority('text'), () => stage({ store, profileId, peerId: scope.peerId,
          expectedPairRevision: scope.pairRevision,
          friendSinceMs: scope.friendSinceMs, messageId: request.messageId,
          ...(request.action && { action: request.action, text: request.text }),
          ...(typeof request.pinned === 'boolean' && { pinned: request.pinned, direction: request.direction }),
          signal, requireCurrent: currentText }));
        if (!currentText()) return { status: 'locked' };
        if (result?.status === 'unchanged' && typeof request.pinned === 'boolean') return { status: 'unchanged' };
        if (result?.status !== 'staged') return { status: 'unavailable' };
        lease.outbox?.worker?.wake();
        if ((request.action || typeof request.pinned === 'boolean') && onTimelineChanged) void Promise.resolve().then(() => {
          if (currentText()) return onTimelineChanged();
        }).catch(() => {});
        return { status: 'queued' };
      }, true);
    } catch (error) {
      return { status: !currentScope() || error instanceof RequestActionRevoked ? 'locked' : 'unavailable' };
    }
  }

  async function withinAttachmentPair(attachment, lease, mayProceed, use) {
    const { profileId, peerId, friendSinceMs, pairRevision } = attachment;
    const { store } = lease;
    const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
    async function checkIdentity() {
      const confirmed = await readIdentity();
      if (!mayProceed() || confirmed?.profileId !== profileId) throw new AttachmentActionStopped('locked');
    }
    return store.transaction(async tx => {
      if (!mayProceed()) throw new AttachmentActionStopped('locked');
      const pair = await readCurrentFriend(tx, pairs, profileId, peerId);
      if (!pair || pair.friendSinceMs !== friendSinceMs || pair.revision !== pairRevision) {
        throw new AttachmentActionStopped('none');
      }
      await checkIdentity();
      const result = await use(tx);
      await checkIdentity();
      return result;
    }, () => { if (!mayProceed()) throw new AttachmentActionStopped('locked'); });
  }

  async function writeOutgoingAttachment(attachment, lease, signal, mayProceed, work, source) {
    const { profileId, peerId, friendSinceMs, pairRevision } = attachment;
    await withinAttachmentPair(attachment, lease, mayProceed, () => undefined);
    const local = await messaging.fileOutbox.authorizeLocal({ profileId, peerId, friendSinceMs, expectedPairRevision: pairRevision,
      storage: lease.store, signal, requireCurrent: mayProceed });
    try {
      if (!mayProceed()) throw new AttachmentActionStopped('locked');
      if (!local || ![local.deviceId, local.originAuthorization].every(id => typeof id === 'string' && profilePattern.test(id)) ||
          typeof local.requireCurrent !== 'function' || local.requireCurrent() !== true) return { status: 'unavailable' };
      const requireCurrent = () => mayProceed() && local.requireCurrent() === true;
      return await withOrdinaryPriority(priority('file'), () => work({ storage: { transaction: use => {
        const write = () => withinAttachmentPair(attachment, lease, requireCurrent, use);
        return typeof local.withCurrent === 'function' ? local.withCurrent(write) : write();
      } }, directory: attachmentFiles.directory(profileId), ...source, profileId, peerId, deviceId: local.deviceId,
      originAuthorization: local.originAuthorization, expectedPairRevision: pairRevision, requireCurrent, signal, now }));
    } finally { await local?.release?.(); }
  }

  async function queueOutgoingAttachment(selection, documentIsCurrent) {
    const slot = attachmentSlot;
    const attachment = slot?.audience;
    if (!attachment || attachment.peerId !== selection.peerId || slot.token !== selection.token) return { status: 'unavailable' };
    const { profileId } = attachment;
    const retry = selection.messageId !== undefined;
    const voice = selection.voice;
    const audienceIsCurrent = () => documentIsCurrent() && attachmentAudience === attachment &&
      ((!retry && !voice) || attachmentSlot === slot);
    let controller;
    async function precheck() {
      const epoch = revision;
      const lease = await acquireAttachmentStore(epoch, profileId);
      return withinAttachmentPair(attachment, lease, () => current === lease && allowed(epoch) && audienceIsCurrent() && attachmentSlot === slot,
        () => undefined);
    }
    try {
      if (!audienceIsCurrent()) return { status: 'locked' };
      let source;
      if (retry) {
        source = { messageId: selection.messageId };
      } else if (voice) {
        source = { voice };
      } else {
        await precheck();
        if (!audienceIsCurrent() || !foreground()) return { status: 'locked' };
        // The chooser may revoke the first foreground lease and token.
        // The selected audience and document must still match afterward.
        const sourcePath = await attachmentFiles.pickSource();
        if (!audienceIsCurrent()) return { status: 'locked' };
        if (sourcePath === null) return { status: 'cancelled' };
        source = { sourcePath };
      }
      const epoch = revision;
      const lease = await acquireAttachmentStore(epoch, profileId);
      controller = new AbortController();
      attachmentTransfer = controller;
      const { signal } = controller;
      const mayProceed = () => !signal.aborted && current === lease && allowed(epoch) && audienceIsCurrent();
      const work = retry ? attachmentFiles.retry ?? retryFriendsFileIntent : voice ? attachmentFiles.queueVoice : attachmentFiles.queue;
      const result = await writeOutgoingAttachment(attachment, lease, signal, mayProceed, work, source);
      if (result?.status !== 'queued') return { status: retry && result?.status === 'none' ? 'none' : 'unavailable' };
      lease.fileOutbox?.worker?.wake();
      return { status: 'queued' };
    } catch (error) {
      if (error instanceof AttachmentActionStopped) return { status: error.status };
      return { status: controller?.signal.aborted || !audienceIsCurrent() ? 'locked' : 'unavailable' };
    } finally {
      if (attachmentTransfer === controller) attachmentTransfer = undefined;
    }
  }

  function readRelationship(store, profileId, peerId, epoch) {
    if (peerId === profileId) return { status: 'invalid-request' };
    const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
    return store.transaction(async tx => {
      if (!allowed(epoch)) return { status: 'locked' };
      const snapshot = await pairs.readPairFromTransaction(tx, profileId, peerId);
      const relationship = currentRelationship(snapshot?.pair, now());
      if (!relationship) return { status: 'none' };
      return { status: 'ready', relationship, pairRevision: snapshot.pair.revision };
    });
  }

  function changeRelationship(store, profileId, request, epoch) {
    const { peerId, action, token } = request;
    const binding = relationshipTokens.get(token);
    if (!binding || binding.profileId !== profileId || binding.peerId !== peerId || binding.epoch !== epoch ||
        (action === 'unblock' ? 'blocked' : 'friends') !== binding.relationship) return { status: 'none' };
    relationshipTokens.delete(token);
    const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
    return store.transaction(async tx => {
      if (!allowed(epoch)) return { status: 'locked' };
      const snapshot = await pairs.readPairFromTransaction(tx, profileId, peerId);
      const readAt = now();
      if (currentRelationship(snapshot?.pair, readAt) !== binding.relationship ||
          snapshot.pair.revision !== binding.pairRevision) return { status: 'none' };
      const identity = await readIdentity();
      if (!allowed(epoch) || identity?.profileId !== profileId) return { status: 'locked' };
      // The common transition contract requires a positive limit. A local close admits no requests.
      const transition = applyFriendshipEvent({
        localProfileId: profileId, peerProfileId: peerId, previous: snapshot.pair, nowMs: readAt, maximumRequests: 1,
        event: { kind: action, actorProfileId: profileId, expectedRevision: binding.pairRevision },
      });
      if (!transition.nextState) return { status: 'unavailable' };

      const temporaryRooms = [];
      if (action !== 'unblock') {
        const episodeId = acceptedFriendsEpisode(snapshot.pair, profileId, peerId);
        const ignoreInvalid = code => error => { if (error?.code === code) return []; throw error; };
        // A corrupt optional transport record cannot prevent a local block.
        const original = await listTemporaryConsentsFromTransaction(tx, { localProfileId: profileId, nowMs: readAt })
          .catch(ignoreInvalid('TEMPORARY_FRIENDS_CONSENT_INVALID'));
        for (const entry of original) {
          if (!entry.revoked && entry.active?.expiresAtMs > readAt && entry.job.peerProfileId === peerId &&
              entry.job.friendSinceMs === snapshot.pair.friendSinceMs) {
            temporaryRooms.push({ ...entry.binding, expiresAtMs: entry.active.expiresAtMs });
          }
        }
        const siblings = await listHistoricalTemporarySiblingRoutesFromTransaction(tx, { localProfileId: profileId,
          peerProfileId: peerId, episodeId, nowMs: readAt }).catch(ignoreInvalid('TEMPORARY_SIBLING_ROUTE_INVALID'));
        for (const route of siblings) {
          temporaryRooms.push({ ...route.temporaryRoom, expiresAtMs: route.expiresAtMs });
        }
      }
      const written = await pairs.compareAndSetPairFromTransaction(tx, profileId, peerId, snapshot,
        { ...snapshot, pair: transition.nextState });
      if (written) {
        invalidateLifecycleFreshness();
        await recordLocalFriendsClosureFromTransaction(tx, { localProfileId: profileId, peerProfileId: peerId,
          previous: snapshot.pair, next: transition.nextState, action, temporaryRooms, nowMs: readAt });
        if (action !== 'unblock' && typeof signLifecycleClosure === 'function') {
          const episodeId = acceptedFriendsEpisode(snapshot.pair, profileId, peerId);
          const signed = await appendLocalSignedLifecycleClosureFromTransaction(tx, { profileId, peerId,
            episodeId, action,
            pairRevision: transition.nextState.revision, changedAtMs: readAt,
            sign: entry => signLifecycleClosure(entry, () => allowed(epoch)) });
          if (signed && enablePeerClosureControl === true && acceptedConsentProvider()?.trackRevocations === true) {
            try {
              await stageFromLocalClosureTransaction(tx, { profileId, peerId, episodeId, action,
                pairRevision: transition.nextState.revision, previousPair: snapshot.pair, nowMs: readAt });
            } catch {
              // Optional transport cannot prevent an offline local block/remove.
            }
          }
        }
      }
      if (written && action !== 'unblock') {
        await clearFriendsRelationshipProofFromTransaction(tx, { localProfileId: profileId, peerProfileId: peerId });
        if (acceptedConsentProvider()?.trackRevocations === true) {
          await queueFriendsConsentRevocationsFromTransaction(tx, { localProfileId: profileId, peerProfileId: peerId, nowMs: readAt });
        }
      }
      await verifyBeforeCommit(profileId, epoch);
      return { status: written ? 'updated' : 'none' };
    });
  }

  function invalidateRelationship(peerId) {
    if (relayDiagnosticsSlot?.peerId === peerId) clearRelayDiagnostics();
    clearRelayCandidates(peerId);
    for (const [token, binding] of cursors) {
      if (binding.peerId === peerId || ['friends', 'requests', 'blocked'].includes(binding.operation)) cursors.delete(token);
    }
    for (const tokens of [readTokens, draftTokens, relationshipTokens, requestTokens]) {
      for (const [token, binding] of tokens) {
        if (binding.peerId === peerId) tokens.delete(token);
      }
    }
    searchCursors.clear();
    invalidateBookmarks(peerId);
    for (const [key, intent] of sendIntents) {
      if (intent.peerId === peerId) sendIntents.delete(key);
    }
    if (sendSlot?.peerId === peerId) revokeSend();
    if (deliverySlot?.peerId === peerId) deliverySlot = undefined;
    if (attachmentAudience?.peerId === peerId) clearAttachmentAudience();
    else if (thumbnailAudience?.peerId === peerId) clearThumbnailAudience();
  }

  function ownRelationshipClosed(profileId, peerId) {
    if (current?.profileId !== profileId || !profilePattern.test(peerId)) return;
    invalidateRelationship(peerId);
    current.consentRevocations?.wake();
    current.temporaryConsent?.wake();
    for (const notify of [onTimelineChanged, onBadgeChanged]) {
      if (notify && mayRead()) void Promise.resolve().then(() => { if (mayRead()) return notify(); }).catch(() => {});
    }
  }

  function runRequestJob(lease, epoch, run, allowDelivery = false) {
    const controller = new AbortController();
    const { signal } = controller;
    const { profileId, store } = lease;
    const requireCurrent = () => !signal.aborted && current === lease && allowed(epoch);

    async function requireIdentity() {
      if (!requireCurrent()) throw new RequestActionRevoked('locked');
      const identity = await readIdentity();
      if (!requireCurrent() || identity?.profileId !== profileId) throw new RequestActionRevoked('locked');
    }

    const scoped = source => Object.freeze({
      transaction(work, beforeCommit) {
        if (!requireCurrent()) throw new RequestActionRevoked('locked');
        const guard = () => {
          if (!requireCurrent()) throw new RequestActionRevoked('locked');
          beforeCommit?.();
        };
        return source.transaction(async tx => {
          await requireIdentity();
          const result = await work(tx);
          await requireIdentity();
          guard();
          return result;
        }, guard);
      },
    });
    const scopedStore = allowDelivery && typeof store.delivery === 'function'
      ? Object.freeze({ ...scoped(store), delivery(bind) {
        if (!requireCurrent()) throw new RequestActionRevoked('locked');
        return scoped(store.delivery(bind));
      } })
      : scoped(store);
    registerFriendsStoreScope(scopedStore, lease.storeIdentity ??= Object.freeze({}));
    const jobs = lease.requestJobs ??= new Set();
    const job = { controller };
    job.task = Promise.resolve().then(async () => {
      await requireIdentity();
      return run({ store: scopedStore, profileId, signal, requireCurrent });
    }).finally(() => jobs.delete(job));
    jobs.add(job);
    return job.task;
  }

  function wakeRequestOutbox(lease, epoch) {
    const provider = messaging?.requestActions;
    if (!provider || !allowed(epoch) || current !== lease) return;
    const lifecycle = lease.requestOutbox ??= { pending: false };
    lifecycle.pending = true;
    try { onResolutionAttempt?.('outbox-wake', lifecycle.running ? 'running' : 'start'); } catch {}
    if (lifecycle.running) return;
    lifecycle.running = runRequestJob(lease, epoch, async scope => {
      // Publish only after the sealed response has committed and IPC may return.
      await new Promise(resolve => setImmediate(resolve));
      try { onResolutionAttempt?.('outbox-run', 'started'); } catch {}
      await drainFriendResolutions({ ...scope,
        onAttempt: onResolutionAttempt,
        listPendingResolutions: input => provider.listPendingResolutions(input),
        async submitResolution(input) {
          const result = await provider.submitResolution(input);
          if (input.crossed && result?.status === 'relay-accepted' && scope.requireCurrent()) {
            lease.acceptedConsent?.wake();
          }
          if (result?.status === 'relay-accepted' && scope.requireCurrent()) lease.temporaryConsent?.wake();
          return result;
        },
        consumeWake() {
          const pending = lifecycle.pending;
          lifecycle.pending = false;
          return pending;
        },
      });
    }).catch(error => {
      try { onResolutionAttempt?.('outbox-run-error', error?.code ?? error?.status ?? error?.name ?? 'unknown'); } catch {}
    }).finally(() => {
      lifecycle.running = undefined;
      if (lifecycle.pending) wakeRequestOutbox(lease, epoch);
    });
  }

  function startFirstContactOutbox(lease, epoch) {
    const provider = messaging?.firstContactRequests;
    if (typeof provider?.openWorker !== 'function' || lease.firstContactOutbox) return;
    const live = () => allowed(epoch) && current === lease;
    let timer;
    let running = false;
    let pending = false;
    let failures = 0;
    const reportAttempt = status => {
      try { onFirstContactAttempt?.(status); } catch { /* Diagnostics cannot affect delivery. */ }
    };

    async function drain({ store, profileId, signal, requireCurrent }) {
      const intents = (await listFirstContactIntents({ storage: store, localProfileId: profileId }))
        .filter(intent => intent.expiresAtMs > now());
      if (!requireCurrent() || !intents.length) {
        reportAttempt(!intents.length ? 'no-live-intents' : 'worker-not-current');
        return false;
      }
      const worker = await provider.openWorker({ storage: store, profileId, signal, requireCurrent });
      if (!requireCurrent()) return false;
      if (typeof worker?.resume !== 'function') {
        reportAttempt('worker-unavailable');
        return true;
      }
      let retry = false;
      for (const intent of intents) {
        if (!requireCurrent()) return false;
        if (now() >= intent.expiresAtMs) continue;
        try {
          reportAttempt('attempt-started');
          const result = await worker.resume({ requestId: intent.requestId, signal });
          const attemptStatus = result?.status === 'retry' &&
            ['prekey-claim', 'request-submit'].includes(result.phase)
            ? `retry-${result.phase}` : result?.status;
          reportAttempt(typeof attemptStatus === 'string' ? attemptStatus : 'invalid-result');
          if (result?.status === 'relay-accepted' && requireCurrent()) {
            wakeRequestOutbox(lease, epoch);
            lease.requestResponseReceiver?.wake();
            if (onTimelineChanged) {
              void Promise.resolve().then(() => { if (requireCurrent()) return onTimelineChanged(); }).catch(() => {});
            }
          }
          if (!['relay-accepted', 'intent-unavailable', 'intent-expired', 'device-mismatch', 'pair-unavailable'].includes(result?.status)) retry = true;
        } catch (error) {
          // The unpublished installed QA observes only a fixed error category.
          // Never copy an exception message (which can contain route details)
          // into the profile marker.
          const categories = {
            DM_RELAY_MAILBOX_BUSY: 'mailbox-busy',
            DM_RELAY_MAILBOX_CLOSED: 'mailbox-closed',
            DM_RELAY_MAILBOX_DENIED: 'mailbox-denied',
            DM_RELAY_MAILBOX_PROTOCOL: 'mailbox-protocol',
            ECONNREFUSED: 'connection-refused',
            ECONNRESET: 'connection-reset',
            ETIMEDOUT: 'connection-timeout',
          };
          const category = typeof error?.code === 'string' && Object.hasOwn(categories, error.code)
            ? categories[error.code] : 'other';
          reportAttempt(`worker-error-${category}`);
          retry = true;
        }
      }
      return retry;
    }

    function schedule(delay) {
      if (!live()) return;
      timer = setTimeout(async () => {
        timer = undefined;
        if (!live()) return;
        running = true;
        pending = false;
        const retry = await runOutsideWriter(() => runRequestJob(lease, epoch, drain)).catch(() => true);
        running = false;
        if (!live()) return;
        if (pending || !retry) {
          failures = 0;
          if (pending) schedule(0);
          return;
        }
        const plan = planDMRetry({ failedAttemptIndex: failures, maxAttempts: 5, baseDelayMs: 5000,
          maxDelayMs: 30000, nowMs: 0, expiresAtMs: 30001, random: randomInt(1_000_000) / 1_000_000, retryable: true });
        failures = Math.min(4, failures + 1);
        schedule(plan.state === 'scheduled' ? plan.delayMs : 30000);
      }, delay);
      timer.unref();
    }

    function wake() {
      if (!live()) return;
      pending = true;
      if (running) return;
      clearTimeout(timer);
      schedule(0);
    }

    lease.firstContactOutbox = { wake, stop() { clearTimeout(timer); } };
    wake();
  }

  function startRequestReceiver(lease, epoch, slot, openReceiver, allowDelivery = false) {
    if (lease[slot]) return;
    let wakeIdle;
    lease[slot] = { wake() { wakeIdle?.(); } };

    function waitForPoll(signal, delay, canWake) {
      if (signal.aborted) return Promise.resolve();
      return new Promise(resolve => {
        function finish() {
          clearTimeout(timer);
          signal.removeEventListener('abort', finish);
          if (wakeIdle === finish) wakeIdle = undefined;
          resolve();
        }
        const timer = setTimeout(finish, delay);
        timer.unref();
        if (canWake) wakeIdle = finish;
        signal.addEventListener('abort', finish, { once: true });
      });
    }

    // Each receive path owns its cursor and retry schedule. Keep the receiver,
    // scoped writer and abort signal in one tracked job until retirement.
    void runOutsideWriter(() => runRequestJob(lease, epoch, async scope => {
      const { signal, requireCurrent } = scope;
      let receiver;
      let failures = 0;
      function closeReceiver() {
        const opened = receiver;
        receiver = undefined;
        try { opened?.close?.(); } catch { /* Continue draining the tracked job. */ }
      }

      signal.addEventListener('abort', closeReceiver, { once: true });
      try {
        while (requireCurrent()) {
          let more = false;
          let delay;
          try {
            if (!receiver) {
              receiver = await openReceiver(scope);
              if (!requireCurrent()) break;
              if (typeof receiver?.poll !== 'function' || typeof receiver.close !== 'function') {
                closeReceiver();
                throw new Error('Friends receiver is unavailable');
              }
            }
            const { committed, more: hasMore } = await receiver.poll();
            if (!Number.isSafeInteger(committed) || committed < 0 ||
                (hasMore !== undefined && typeof hasMore !== 'boolean')) throw new Error('Invalid Friends receive result');
            if (!requireCurrent()) break;
            if (committed > 0) {
              if (slot === 'firstContactReceiver') {
                wakeRequestOutbox(lease, epoch);
                lease.requestResponseReceiver?.wake();
              }
              if (slot === 'requestResponseReceiver') lease.temporaryConsent?.wake();
              for (const notify of [onTimelineChanged, onBadgeChanged]) {
                if (notify) void Promise.resolve().then(() => { if (requireCurrent()) return notify(); }).catch(() => {});
              }
            }
            more = hasMore === true;
            delay = more ? 100 + randomInt(151) : 5000 + randomInt(501);
            failures = 0;
          } catch (error) {
            if (!requireCurrent()) break;
            if (slot === 'requestResponseReceiver') {
              try { onResolutionAttempt?.('poll-error', error?.code ?? error?.name ?? 'unknown'); } catch {}
            }
            const plan = planDMRetry({ failedAttemptIndex: failures, maxAttempts: 5, baseDelayMs: 5000,
              maxDelayMs: 30000, nowMs: 0, expiresAtMs: 30001, random: randomInt(1_000_000) / 1_000_000, retryable: true });
            failures = Math.min(4, failures + 1);
            delay = plan.state === 'scheduled' ? plan.delayMs : 30000;
          }
          if (requireCurrent()) await waitForPoll(signal, delay, !more);
        }
      } finally {
        signal.removeEventListener('abort', closeReceiver);
        closeReceiver();
      }
    }, allowDelivery)).catch(() => {});
  }

  function startRequestReceivers(lease, epoch) {
    if (enablePeerClosureControl === true && typeof messaging?.peerClosure?.send === 'function' &&
        typeof messaging.peerClosure.receive === 'function' && typeof messaging?.outbox?.getDeviceId === 'function') {
      startRequestReceiver(lease, epoch, 'peerClosureControl', ({ store, profileId, signal, requireCurrent }) => ({
        close() {},
        async poll() {
          const deviceId = await messaging.outbox.getDeviceId({ profileId, signal });
          if (!requireCurrent() || !profilePattern.test(deviceId ?? '')) return { committed: 0 };
          const sent = await messaging.peerClosure.send({ storage: store, profileId, signal, requireCurrent });
          const received = requireCurrent() ? await messaging.peerClosure.receive({
            storage: store, profileId, deviceId, signal, requireCurrent }) : null;
          return { committed: (sent?.submitted ?? 0) + (received?.imported ?? 0) };
        },
      }));
    }
    const firstContact = messaging?.firstContactRequests;
    if (typeof firstContact?.openReceiver === 'function') {
      startRequestReceiver(lease, epoch, 'firstContactReceiver', ({ store, ...scope }) =>
        firstContact.openReceiver({ ...scope, storage: store }));
    }

    const temporaryConsent = messaging?.temporaryConsent;
    if (typeof temporaryConsent?.acquire === 'function') {
      startRequestReceiver(lease, epoch, 'temporaryConsent', ({ store, profileId, signal, requireCurrent }) => {
        const sibling = messaging.openTemporarySiblingDispatcher?.({ storage: store, profileId, signal, requireCurrent });
        return { close() {}, async poll() {
          const result = await processTemporaryFriendsConsents({ storage: store, localProfileId: profileId, signal,
            requireCurrent, acquire: temporaryConsent.acquire, acquireRefresh: temporaryConsent.acquireRefresh,
            pacing: temporaryConsentPacing, now });
          const added = requireCurrent() && await sibling?.poll();
          return { committed: result.activeChanged || added ? 1 : 0 };
        } };
      });
    }

    if (typeof messaging?.processPendingText === 'function') {
      startRequestReceiver(lease, epoch, 'pendingTextReceiver', ({ store, profileId, signal, requireCurrent }) => {
        let after;
        return {
          close() {},
          async poll() {
            const result = await withOrdinaryPriority(priority('text'), () => messaging.processPendingText({
              storage: store, profileId, signal, requireCurrent, after }));
            after = result.after;
            if (result.committed && requireCurrent()) lease.outbox?.worker?.wake();
            return { committed: result.committed + (result.expired ?? 0) + (result.updated ?? 0), more: false };
          },
        };
      }, true);
    }

    if (typeof messaging?.openSiblingConsentReceiver === 'function') {
      startRequestReceiver(lease, epoch, 'siblingConsentReceiver', ({ store, profileId, signal, requireCurrent }) => {
        const receiver = messaging.openSiblingConsentReceiver();
        let cursor = '';
        let round = 0;
        return {
          close: () => receiver.invalidate(),
          async poll() {
            const peers = await store.transaction(tx => tx.listFriendsPairPeers(profileId, cursor, 5));
            const page = peers.slice(0, 4);
            cursor = peers.length > 4 ? page.at(-1) : '';
            for (const peerId of page) {
              if (!requireCurrent()) break;
              const scope = { storage: store, profileId, peerId, signal, requireCurrent };
              try {
                const list = await receiver.list(scope);
                if (list.status !== 'ready' || !requireCurrent()) continue;
                const offset = round % (list.items.length || 1);
                const ordered = list.items.slice(offset).concat(list.items.slice(0, offset));
                for (const { token } of ordered.slice(0, 4)) {
                  if (!requireCurrent()) break;
                  const offer = await receiver.accept({ ...scope, token });
                  if (offer.status !== 'ready' || !requireCurrent()) continue;
                  const operation = { ...scope, offer };
                  let observed = await receiver.lookup(operation);
                  if (observed.status === 'inactive' && now() < offer.challengeExpiresAtMs) {
                    await receiver.confirm(operation);
                    observed = await receiver.lookup(operation);
                  }
                  if (observed.status === 'active' && typeof receiver.promote === 'function' && requireCurrent()) {
                    const snapshot = await receiver.promote(operation);
                    if (snapshot?.status === 'active-snapshot' && requireCurrent()) {
                      await acceptedConsentProvider()?.onActiveSnapshot?.({
                        snapshot, storage: store, signal, leaseSignal: signal, requireCurrent,
                      });
                      if (acceptedConsentProvider()?.recoverSiblingReceipts === true) lease.acceptedConsent?.wake();
                    }
                  }
                }
              } catch {
                // An unavailable route must not delay other friends on this page.
              }
            }
            if (!cursor) round = (round + 1) % 1024;
            return { committed: 0, more: cursor !== '' };
          },
        };
      });
    }

    startAlternateConsentWorker(lease, epoch);

    const actions = messaging?.requestActions;
    if (typeof actions?.listIncomingResolutions !== 'function' || typeof actions.receiveResolution !== 'function') return;
    startRequestReceiver(lease, epoch, 'requestResponseReceiver', scope => {
      const { requireCurrent } = scope;
      let cursor = null;
      return {
        close() {},
        async poll() {
          const page = await actions.listIncomingResolutions({ ...scope, cursor,
            ...(onResolutionAttempt && { diagnose: onResolutionAttempt }) });
          if (!requireCurrent()) return { committed: 0 };
          try { onResolutionAttempt?.('page', page.items.length ? 'candidates' : 'empty'); } catch {}
          cursor = page.nextCursor;
          let committed = 0;
          for (const { peerProfileId, requestId } of page.items) {
            if (!requireCurrent()) break;
            try {
              const result = await actions.receiveResolution({ ...scope, peerId: peerProfileId, requestId });
              try { onResolutionAttempt?.('receive', result?.status ?? 'unknown'); } catch {}
              if (!requireCurrent()) continue;
              if (result?.status === 'duplicate' && result.decision === 'crossed-consent' && result.acknowledged) {
                lease.acceptedConsent?.wake();
              }
              if (result?.status !== 'committed') continue;
              if (result.decision !== 'crossed-consent') invalidateRelationship(peerProfileId);
              if (result.decision === 'friends' || result.decision === 'crossed-consent') lease.acceptedConsent?.wake();
              committed++;
            } catch (error) {
              try { onResolutionAttempt?.('error', error?.code ?? error?.name ?? 'unknown'); } catch {}
              // A single unavailable return route cannot delay other responses.
            }
          }
          return { committed, more: cursor !== null };
        },
      };
    });
  }

  function alternateConsentWorkerEnabled() {
    return typeof messaging?.alternateDevices?.advance === 'function' || typeof messaging?.openAlternateConsentWorker === 'function';
  }

  function startAlternateConsentWorker(lease, epoch) {
    if (!alternateConsentWorkerEnabled()) return;
    startRequestReceiver(lease, epoch, 'alternateConsentWorker', ({ store, profileId, signal, requireCurrent }) => {
      const receiver = messaging.openAlternateConsentWorker?.();
      const advances = [receiver?.advance, messaging.alternateDevices?.advance].filter(advance => typeof advance === 'function');
      let cursor = '';
      return {
        close: () => receiver?.invalidate(),
        async poll() {
          if (!advances.length) return { committed: 0 };
          const peers = await store.transaction(tx => tx.listFriendsPairPeers(profileId, cursor, 5));
          const page = peers.slice(0, 4);
          cursor = peers.length > 4 ? page.at(-1) : '';
          let committed = 0;
          for (const peerId of page) {
            const scope = { storage: store, profileId, peerId, signal, requireCurrent };
            for (const advance of advances) {
              if (!requireCurrent()) break;
              try {
                const result = await advance(scope);
                if (requireCurrent() && Number.isSafeInteger(result?.committed) && result.committed > 0) committed += result.committed;
              } catch {
                // Continue checking other authorized attempts if a Relay is unavailable.
              }
            }
          }
          if (committed && requireCurrent()) {
            lease.acceptedConsent?.wake();
            lease.pendingTextReceiver?.wake();
          }
          return { committed, more: cursor !== '' };
        },
      };
    });
  }

  function acceptedConsentProvider() {
    const provider = messaging?.acceptedConsent;
    return typeof provider?.authorize === 'function' ? provider : null;
  }

  function startConsentRevocations(lease, epoch) {
    const provider = acceptedConsentProvider();
    if (provider?.trackRevocations !== true || typeof provider.revoke !== 'function') return;
    startRequestReceiver(lease, epoch, 'consentRevocations', ({ store, profileId, signal, requireCurrent }) => {
      let previousRequestId;
      return {
        close() {},
        async poll() {
          const pending = await listFriendsConsentRevocations({ storage: store, localProfileId: profileId, nowMs: now() });
          const start = pending.findIndex(item => item.requestId === previousRequestId);
          const ordered = start === -1 ? pending : pending.slice(start + 1).concat(pending.slice(0, start + 1));
          for (const context of ordered.slice(0, 4)) {
            if (!requireCurrent()) break;
            previousRequestId = context.requestId;
            try {
              await provider.revoke({ context, storage: store, signal, requireCurrent });
            } catch {
              // An inaccessible Relay must not delay retries for other routes.
            }
          }
          return { committed: 0 };
        },
      };
    });
  }

  function startAcceptedConsent(lease, epoch) {
    const provider = acceptedConsentProvider();
    if (!provider || lease.acceptedConsent) return;
    const controller = new AbortController();
    const { signal } = controller;
    const { profileId } = lease;
    const live = () => !signal.aborted && current === lease && allowed(epoch);
    let running;
    let timer;
    let pending = false;
    let failures = 0;
    let nextRosterCheckAtMs;

    async function profileIsCurrent(requireCurrent) {
      if (!requireCurrent()) return false;
      const identity = await readIdentity();
      return requireCurrent() && identity?.profileId === profileId;
    }

    async function run({ store, signal, requireCurrent }) {
      const pass = new AbortController();
      const passSignal = AbortSignal.any([signal, pass.signal]);
      const acquire = input => provider.authorize({ ...input, storage: store, requireCurrent });
      try {
        const recovered = await provider.refreshActiveRoutes?.({
          storage: store, profileId, signal: passSignal, leaseSignal: controller.signal, requireCurrent,
        });
        nextRosterCheckAtMs = recovered?.nextRosterCheckAtMs;
        if (recovered?.receiptsRecovered && requireCurrent() && onTimelineChanged) {
          void Promise.resolve().then(() => { if (requireCurrent()) return onTimelineChanged(); }).catch(() => {});
        }
        const result = await processPendingAcceptedConsents({ storage: store, localProfileId: profileId, signal: passSignal,
          requireCurrent, now, trackRevocations: provider.trackRevocations === true,
          enableReauthPredecessorCapture: provider.enableReauthPredecessorCapture === true,
          async authorize(input) {
            if (!await profileIsCurrent(requireCurrent)) return null;
            const authority = await acquire(input);
            if (!authority || authority.digest !== undefined || authority.binding !== input.binding ||
                !authority.mailbox?.supportsDirectConsentIssue || !requireCurrent()) return authority;
            if (input.operation === 'lookup') return { ...authority, digest: input.expectedDigest };
            const offer = await issueAcceptedConsentOffer({ storage: store, localProfileId: profileId,
              peerProfileId: input.context.peerProfileId, authorize: acquire, requireCurrent, signal: passSignal,
              includeRouteExpiry: provider.trackRevocations === true, now });
            if (!offer || offer.binding !== input.binding || !requireCurrent()) return null;
            return { ...authority, digest: offer.digest, expiresAtMs: Math.min(authority.expiresAtMs, offer.expiresAtMs),
              routeExpiresAtMs: offer.routeExpiresAtMs };
          },
        });
        if (typeof provider.onActiveSnapshot === 'function') {
          for (const snapshot of [...(recovered?.activeSnapshots ?? []), ...result.activeSnapshots]) {
            if (!await profileIsCurrent(requireCurrent)) break;
            if (now() >= snapshot.expiresAtMs) continue;
            // Private observation only. The consumer reauthorizes any use.
            try {
              const installed = await provider.onActiveSnapshot({ snapshot, signal: passSignal, requireCurrent,
                storage: store, leaseSignal: controller.signal });
              if (installed === true && requireCurrent()) lease.pendingTextReceiver?.wake();
              if (installed === true && (provider.sendReadReceipts === true || provider.publishProposalCapability === true ||
                  provider.publishGalleryCapability === true) && requireCurrent()) {
                pending = true;
              }
            } catch { /* A consumer may cancel. */ }
          }
        }
        return recovered?.retry === true || result.pending > 0 || result.awaitingActiveLookup.length > 0;
      } finally {
        pass.abort();
      }
    }

    function schedule(delay) {
      if (!live()) return;
      timer = setTimeout(() => {
        timer = undefined;
        if (!live()) return;
        pending = false;
        nextRosterCheckAtMs = undefined;
        running = runOutsideWriter(() => withOrdinaryPriority(priority('receipt'), () => runRequestJob(lease, epoch, run,
          provider.recoverSiblingReceipts === true || provider.sendReadReceipts === true ||
            typeof messaging?.profileExchange?.stagePresence === 'function')))
          .catch(error => !(error instanceof RequestActionRevoked))
          .then(retry => {
            running = undefined;
            if (!live()) return;
            if (pending || !retry) {
              failures = 0;
              if (pending) schedule(0);
              else if (Number.isSafeInteger(nextRosterCheckAtMs)) schedule(Math.min(5 * 60_000, Math.max(0, nextRosterCheckAtMs - now())));
              return;
            }
            const plan = planDMRetry({ failedAttemptIndex: failures, maxAttempts: 5, baseDelayMs: 5000,
              maxDelayMs: 30000, nowMs: 0, expiresAtMs: 30001, random: randomInt(1_000_000) / 1_000_000, retryable: true });
            failures = Math.min(4, failures + 1);
            schedule(plan.state === 'scheduled' ? plan.delayMs : 30000);
          });
      }, delay);
      timer.unref();
    }

    function wake() {
      if (!live()) return;
      priority('receipt')?.invalidate();
      pending = true;
      if (running) return;
      clearTimeout(timer);
      schedule(0);
    }

    const subscription = typeof provider.subscribeChanges === 'function' && runOutsideWriter(async () => {
      if (await profileIsCurrent(live)) return provider.subscribeChanges({ profileId, signal, requireCurrent: live, wake });
    });
    const unsubscribe = Promise.resolve(subscription).catch(() => null);
    lease.acceptedConsent = { wake, async stop() {
      controller.abort();
      clearTimeout(timer);
      await Promise.allSettled([running, unsubscribe.then(stop => typeof stop === 'function' ? stop() : undefined)]);
    } };
    wake();
  }

  async function resolveRequest(lease, request, epoch) {
    if (!messaging?.requestActions) return { status: 'unavailable' };
    const binding = requestTokens.get(request.token);
    if (!binding || binding.peerId !== request.peerId || binding.profileId !== lease.profileId) {
      return { status: 'invalid-request' };
    }
    const { profileId, peerId, requestId, requestDigest, pairRevision } = binding;
    const pairs = new FriendsPairStore({ storage: lease.store, localProfileId: profileId });
    try {
      const result = await runRequestJob(lease, epoch, async scope => {
        const currentAction = () => scope.requireCurrent() && requestTokens.get(request.token) === binding;
        const store = Object.freeze({
          transaction: work => scope.store.transaction(async tx => {
            if (!currentAction()) throw new RequestActionRevoked('locked');
            const snapshot = await pairs.readPairFromTransaction(tx, profileId, peerId);
            const at = now();
            if (!Number.isSafeInteger(at) || at <= 0) throw new RequestActionRevoked('unavailable');
            const pair = snapshot?.pair;
            if (!pair || pair.blocked || pair.revision !== pairRevision || pair.changedAtMs > at ||
                !pair.requests.some(row => row.requestId === requestId && row.requestDigest === requestDigest &&
                  row.senderProfileId === peerId && row.recipientProfileId === profileId &&
                  row.status === 'pending' && row.expiresAtMs === binding.expiresAtMs && row.expiresAtMs > at)) {
              throw new RequestActionRevoked('none');
            }
            return work(tx);
          }),
        });
        await store.transaction(() => {});
        return messaging.requestActions.resolveRequest({ ...scope, store, peerId, requestId,
          expectedPairRevision: pairRevision, kind: request.kind, requireCurrent: currentAction });
      });
      if (result?.status === 'queued') {
        invalidateRelationship(peerId);
        wakeRequestOutbox(lease, epoch);
        if (request.kind === 'accept') {
          lease.acceptedConsent?.wake();
          lease.temporaryConsent?.wake();
        }
        return { status: 'queued' };
      }
      if (result?.status === 'none') {
        requestTokens.delete(request.token);
        return { status: 'none' };
      }
      if (result?.status === 'locked') return { status: 'locked' };
      return { status: 'unavailable' };
    } catch (error) {
      if (error instanceof RequestActionRevoked && error.status === 'none') requestTokens.delete(request.token);
      return { status: !allowed(epoch) ? 'locked' : error instanceof RequestActionRevoked ? error.status : 'unavailable' };
    }
  }

  async function cancelLocalRequest(lease, request, epoch) {
    const binding = localRequestTokens.get(request.token);
    if (!binding || binding.profileId !== lease.profileId || binding.peerId !== request.peerId) {
      return { status: 'invalid-request' };
    }
    try {
      const result = await runRequestJob(lease, epoch, scope => {
        const currentAction = () => scope.requireCurrent() && localRequestTokens.get(request.token) === binding;
        if (!currentAction()) throw new RequestActionRevoked('locked');
        return cancelUnstagedFirstContactIntent({ storage: { transaction: work => scope.store.transaction(tx => {
          if (!currentAction()) throw new RequestActionRevoked('locked');
          return work(tx);
        }) }, localProfileId: binding.profileId, localDeviceId: binding.localDeviceId,
          peerProfileId: binding.peerId, requestId: binding.requestId });
      });
      localRequestTokens.delete(request.token);
      if (result.status === 'cancelled') {
        lease.firstContactOutbox?.wake?.();
        if (onTimelineChanged) void Promise.resolve().then(() => { if (allowed(epoch)) return onTimelineChanged(); }).catch(() => {});
      }
      return result;
    } catch (error) {
      return { status: !allowed(epoch) ? 'locked' : error instanceof RequestActionRevoked ? error.status : 'unavailable' };
    }
  }

  function newSendIntent(peerId, friendSinceMs, pairRevision) {
    return { peerId, friendSinceMs, pairRevision, messageId: randomBytes(32).toString('hex') };
  }

  function issueSendToken(profileId, peerId, friendSinceMs, pairRevision, fresh = false, temporaryTextOnly = false) {
    if (typeof messaging?.stage !== 'function') return undefined;
    const token = randomBytes(16).toString('hex');
    const key = profileId + '.' + peerId;
    const retained = fresh ? undefined : sendIntents.get(key);
    const intent = retained?.friendSinceMs === friendSinceMs && retained.pairRevision === pairRevision
      ? retained : newSendIntent(peerId, friendSinceMs, pairRevision);
    sendSlot?.alternateInvitations?.receiver.invalidate();
    sendSlot = { token, key, profileId, peerId, friendSinceMs, pairRevision, intent, temporaryTextOnly };
    return token;
  }

  async function sendConversation(store, profileId, request, epoch) {
    const slot = sendSlot;
    const addressed = request.addressedDocumentCurrent !== undefined;
    const choiceKey = request.standby ? 'standbySend' : 'alternateSend';
    const choice = addressed ? slot?.[choiceKey] : slot;
    const stage = request.standby ? messaging?.stageStandby : addressed ? messaging?.stageAlternate : messaging?.stage;
    if (typeof stage !== 'function') return { status: 'unavailable' };
    if (!slot || !choice || request.token !== choice.token || request.peerId !== slot.peerId || profileId !== slot.profileId) {
      return { status: 'invalid-request' };
    }
    if (slot.temporaryTextOnly && (addressed || request.replyTo !== undefined)) return { status: 'unavailable' };
    const choiceCurrent = () => !addressed || (slot[choiceKey] === choice && now() < choice.target.expiresAtMs && choice.documentCurrent());
    if (!choiceCurrent()) return { status: 'unavailable' };
    if (linkPreviewRequest?.peerId === request.peerId) linkPreviewRequest.controller.abort();
    const { replyTo } = request;
    const controller = new AbortController();
    sending = controller;
    const sendCurrent = () => allowed(epoch) && sendSlot === slot && sending === controller && !controller.signal.aborted &&
      (!addressed || request.addressedDocumentCurrent());
    let replyIsCurrent;
    const requireCurrent = () => sendCurrent() && choiceCurrent() && (!replyTo || replyIsCurrent?.() === true);
    const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
    async function checkIdentity() {
      const identity = await readIdentity();
      if (!sendCurrent() || identity?.profileId !== profileId) throw new ConversationSendRevoked('locked');
      if (!choiceCurrent()) throw new ConversationSendRevoked('unavailable');
    }
    async function withinCurrentPair(tx, callback, checkCommit) {
      if (!sendCurrent()) throw new ConversationSendRevoked('locked');
      const pair = await readCurrentFriend(tx, pairs, profileId, slot.peerId);
      if (!pair || pair.friendSinceMs !== slot.friendSinceMs || pair.revision !== slot.pairRevision) {
        throw new ConversationSendRevoked('none');
      }
      await checkIdentity();
      const result = await callback(tx);
      await checkIdentity();
      checkCommit?.();
      return result;
    }
    async function checkReplyTarget(tx, messageId) {
      const address = { senderProfileId: profileId, recipientProfileId: slot.peerId };
      if (await tx.hasOutgoingReplyTarget?.(address, messageId, replyTo) !== true) {
        throw new ConversationSendRevoked('unavailable');
      }
    }
    function checkReplyAuthority() {
      if (replyTo && replyIsCurrent?.() !== true) throw new ConversationSendRevoked('unavailable');
    }
    // The writer must check the quote and audience again before advancing any session.
    const guard = source => ({
      transaction(callback, beforeCommit) {
        if (!sendCurrent()) throw new ConversationSendRevoked('locked');
        const requireCommit = () => {
          if (!sendCurrent()) throw new ConversationSendRevoked('locked');
          if (!choiceCurrent()) throw new ConversationSendRevoked('unavailable');
          checkReplyAuthority();
          beforeCommit?.();
        };
        return source.transaction(tx => withinCurrentPair(tx, async () => {
          checkReplyAuthority();
          if (replyTo) await checkReplyTarget(tx, choice.intent.messageId);
          if (!sendCurrent()) throw new ConversationSendRevoked('locked');
          checkReplyAuthority();
          return callback(tx);
        }, requireCommit), requireCommit);
      },
    });
    const scopedStore = Object.freeze({
      ...guard(store),
      ...(typeof store.delivery === 'function' && {
        delivery: bind => Object.freeze(guard(store.delivery(bind))),
      }),
    });
    async function chooseQualifiedStandby(intent, previousDigest) {
      const standby = messaging?.standbyText;
      if (addressed || replyTo || slot.temporaryTextOnly || !requireCurrent()) return null;
      const { enabled, activeRoute } = await scopedStore.transaction(async tx => ({
        enabled: await readFriendsRelayAutoRouteFromTransaction(tx, profileId),
        activeRoute: await readActiveAutoRoute(tx, { profileId, peerId: slot.peerId,
          friendSinceMs: slot.friendSinceMs, pairRevision: slot.pairRevision }),
      }));
      if (!requireCurrent()) return null;
      if (activeRoute?.invalid) return { blockPrimary: true };
      if (previousDigest !== undefined || intent.recovered) return activeRoute ? { blockPrimary: true } : null;
      if (activeRoute && (messaging?.autoStandbyTextQualification !== true ||
          typeof standby?.stageExactNewText !== 'function' || typeof standby.listSendTarget !== 'function' ||
          typeof readRelayDiagnostics !== 'function')) return { blockPrimary: true };
      if (messaging?.autoStandbyTextQualification !== true || typeof standby?.stageExactNewText !== 'function' ||
          typeof standby.listSendTarget !== 'function' || typeof readRelayDiagnostics !== 'function') return null;
      if (enabled !== true) return activeRoute ? { blockPrimary: true } : null;
      const successKey = profileId + '.' + slot.peerId;
      const previous = autoRouteSuccesses.get(successKey);
      let authenticatedPrimary;
      const observation = await readRelayDiagnostics({ storage: scopedStore, profileId, peerId: slot.peerId,
        friendSinceMs: slot.friendSinceMs, pairRevision: slot.pairRevision, signal: controller.signal, requireCurrent,
        onAuthenticatedPrimary(proof) { authenticatedPrimary = proof; },
        async readAmbiguousIntent(tx) {
          if (!requireCurrent()) return true;
          const prior = await tx.hasCommittedOutgoingIntent?.({ profileId, peerId: slot.peerId, messageId: intent.messageId,
            textDigest: intent.textDigest, replyTo: intent.replyTo });
          const alternate = await readAlternateTextIntent(tx, slot);
          return prior !== false || alternate !== null;
        } });
      if (!requireCurrent()) return null;
      if (activeRoute && observation?.newTextReadiness?.existing !== 'clear') {
        autoRouteSuccesses.delete(successKey);
        return { blockPrimary: true };
      }
      const returnStep = activeRoute && advanceAutoRouteReturn(previous, {
        route: activeRoute, proof: authenticatedPrimary, primaryVerified: observation?.newTextReadiness?.primary === 'verified',
        existing: observation?.newTextReadiness?.existing,
        nowMs: performance.now(),
      });
      if (activeRoute) {
        if (returnStep?.next) autoRouteSuccesses.set(successKey, returnStep.next);
        else autoRouteSuccesses.delete(successKey);
        if (returnStep?.returnPrimary) return { returnPrimary: activeRoute };
      } else autoRouteSuccesses.delete(successKey);
      if (observation?.newTextReadiness?.existing !== 'clear') return null;
      if (!activeRoute && observation?.technicalTimeout !== true) return null;
      const target = await standby.listSendTarget({ storage: scopedStore, profileId, peerId: slot.peerId,
        friendSinceMs: slot.friendSinceMs, pairRevision: slot.pairRevision, signal: controller.signal,
        requireCurrent }, async tx => await readFriendsRelayAutoRouteFromTransaction(tx, profileId) === true &&
          await tx.hasCommittedOutgoingIntent?.({ profileId, peerId: slot.peerId, messageId: intent.messageId,
            textDigest: intent.textDigest }) === false);
      if (!target || !requireCurrent()) return activeRoute ? { blockPrimary: true } : null;
      if (activeRoute && (!sameProposalRoute(target.route, activeRoute.standby) ||
          target.localDeviceId !== activeRoute.localDeviceId || target.deviceId !== activeRoute.peerDeviceId)) {
        return { blockPrimary: true };
      }
      return { target, activeRoute };
    }
    function markQueued(intent, recovered = false) {
      intent.queued = true;
      intent.recovered = recovered;
      if (current?.store === store) current.outbox?.worker?.wake();
    }
    function observeIntent(intent, includeWaiting = false) {
      return store.transaction(tx => withinCurrentPair(tx, async () => {
        const committed = await tx.hasCommittedOutgoingIntent?.({
          profileId, peerId: slot.peerId, messageId: intent.messageId,
          textDigest: intent.textDigest, replyTo: intent.replyTo,
        }) ?? null;
        if (!includeWaiting || committed !== false) return committed;
        const waiting = (await listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId }))
          .find(item => item.messageId === intent.messageId);
        if (!waiting) return false;
        return waiting.peerProfileId === slot.peerId && waiting.friendSinceMs === slot.friendSinceMs &&
          waiting.pairRevision === slot.pairRevision && !intent.replyTo &&
          createHash('sha256').update(JSON.stringify(waiting.text)).digest().equals(intent.textDigest) ? true : null;
      }));
    }
    function forgetIntent(intent) {
      intent.contentDigest = undefined;
      intent.textDigest = undefined;
      intent.replyTo = undefined;
      sendIntents.delete(choice.key);
    }
    try {
      const contentDigest = createHash('sha256').update(JSON.stringify([request.text, replyTo ?? null])).digest('hex');
      const saved = !replyTo && (typeof messaging?.stageAlternate === 'function' || typeof messaging?.stageStandby === 'function')
        ? await scopedStore.transaction(tx => readAlternateTextIntent(tx, slot)) : null;
      if (!addressed && saved?.contentDigest === contentDigest) {
        const committed = await observeIntent(saved);
        if (committed === true) {
          markQueued(saved, true);
          return { status: 'recovered', messageId: saved.messageId, sendToken: slot.token };
        }
        if (committed !== false) return { status: 'unavailable' };
      }
      if (addressed) {
        const ordinary = [slot.intent, sendIntents.get(slot.key)].find(intent =>
          intent?.contentDigest === contentDigest && intent.friendSinceMs === slot.friendSinceMs && intent.pairRevision === slot.pairRevision);
        if (ordinary) {
          const queued = ordinary.queued === true || await observeIntent(ordinary, true);
          if (queued === true) {
            markQueued(ordinary, true);
            current?.pendingTextReceiver?.wake();
            return { status: 'recovered', messageId: ordinary.messageId, sendToken: slot.token };
          }
          if (queued !== false) return { status: 'unavailable' };
        }
        if (saved?.targetDigest === choice.target.digest) {
          if (choice.intent.messageId !== saved.messageId) choice.intent = saved;
        } else if (saved) {
          const committed = await observeIntent(saved);
          if (committed === null) return { status: 'unavailable' };
          if (committed === true && saved.contentDigest === contentDigest) {
            markQueued(saved, true);
            return { status: 'recovered', messageId: saved.messageId, sendToken: slot.token };
          }
        }
      }
      let intent = choice.intent;
      const changed = intent.contentDigest !== undefined && intent.contentDigest !== contentDigest;
      if (intent.contentDigest !== undefined && !intent.queued) {
        const committed = await observeIntent(intent, !addressed);
        if (committed === true) markQueued(intent, true);
        else if (changed) {
          if (committed !== false) return { status: 'invalid-request' };
          forgetIntent(intent);
          if (addressed) {
            await scopedStore.transaction(tx => tx.removeState(alternateTextIntentNamespace, slot.key));
            choice.intent = newSendIntent(slot.peerId, slot.friendSinceMs, slot.pairRevision);
          }
          return { status: 'retry-ready', sendToken: addressed ? slot.token :
            issueSendToken(profileId, slot.peerId, slot.friendSinceMs, slot.pairRevision, true, slot.temporaryTextOnly) };
        }
      }
      const recoveringEarlierSend = changed && intent.recovered === true;
      if (changed && !recoveringEarlierSend) {
        choice.intent = intent = newSendIntent(slot.peerId, slot.friendSinceMs, slot.pairRevision);
      }
      let relayTTLUnsupported = false;
      if (!intent.queued) {
        if (replyTo && typeof messaging.authorizeReply !== 'function') return { status: 'unavailable' };
        if (replyTo?.author === 'sender' && replyTo.messageId === intent.messageId) return { status: 'invalid-request' };
        await store.transaction(tx => withinCurrentPair(tx, () => {
          if (replyTo) return checkReplyTarget(tx, intent.messageId);
        }));
        if (replyTo) {
          const authority = await messaging.authorizeReply({
            profileId, peerId: slot.peerId, signal: controller.signal, requireCurrent: sendCurrent,
          });
          await checkIdentity();
          if (typeof authority !== 'function') return { status: 'unavailable' };
          replyIsCurrent = authority;
          await scopedStore.transaction(() => {});
        }
        const previousDigest = intent.contentDigest;
        intent.contentDigest = contentDigest;
        intent.textDigest = createHash('sha256').update(JSON.stringify(request.text)).digest();
        intent.replyTo = replyTo;
        sendIntents.delete(choice.key);
        sendIntents.set(choice.key, intent);
        if (sendIntents.size > maxSendIntents) sendIntents.delete(sendIntents.keys().next().value);
        if (addressed) await scopedStore.transaction(tx => writeAlternateTextIntent(tx, slot, choice.target.digest, intent));
        let result;
        let alternateAnchorDigest;
        try {
          const autoTarget = await chooseQualifiedStandby(intent, previousDigest);
          if (autoTarget?.blockPrimary) return { status: 'unavailable' };
          const selectedStage = autoTarget?.target ? (input => messaging.standbyText.stageExactNewText({ ...input,
            verifyLocal: tx => readFriendsRelayAutoRouteFromTransaction(tx, profileId),
            ...(!autoTarget.activeRoute && { onStandbyStaged: (tx, proof) => markActiveAutoRoute(tx, {
              profileId, peerId: slot.peerId, ...proof,
            }) }),
          }, autoTarget.target)) : stage;
          result = await withOrdinaryPriority(priority('text'), () => selectedStage({
            store: scopedStore, profileId, peerId: slot.peerId, friendSinceMs: slot.friendSinceMs,
            expectedPairRevision: slot.pairRevision, messageId: intent.messageId, text: request.text,
            ...(replyTo && { replyTo, allowReplyV2: true }),
            signal: controller.signal, requireCurrent,
            ...(addressed ? { target: choice.target } : {
              onAlternateAnchor(digest) { if (profilePattern.test(digest)) alternateAnchorDigest = digest; },
            }),
          }));
          if (autoTarget?.returnPrimary && result?.status === 'staged') {
            await scopedStore.transaction(tx => clearActiveAutoRoute(tx, { profileId, peerId: slot.peerId,
              friendSinceMs: slot.friendSinceMs, pairRevision: slot.pairRevision }, autoTarget.returnPrimary));
            autoRouteSuccesses.delete(profileId + '.' + slot.peerId);
          }
        } catch (error) {
          if (!sendCurrent() || error instanceof ConversationSendRevoked) throw error;
          if (await observeIntent(intent, !addressed) !== true) throw error;
          markQueued(intent, true);
        }
        if (result?.status === 'staged' || result?.status === 'already-staged') markQueued(intent);
        relayTTLUnsupported = result?.status === 'relay-ttl-unsupported';
        if (!addressed && ['waiting-for-devices', 'authorization-required', 'relay-ttl-unsupported'].includes(result?.status)) {
          markQueued(intent);
          current?.acceptedConsent?.wake();
          current?.pendingTextReceiver?.wake();
        }
        await checkIdentity();
        if (!intent.queued) {
          const committed = await observeIntent(intent, !addressed);
          if (committed === true) markQueued(intent, true);
          else {
            if (!addressed && result?.status === 'temporary-devices-unavailable') {
              forgetIntent(intent);
              return { status: 'temporary-devices-unavailable' };
            }
            if (!addressed && result?.status === 'signal-recovery-required') {
              if (alternateAnchorDigest) slot.alternateAnchorDigest = alternateAnchorDigest;
              forgetIntent(intent);
              return { status: 'signal-recovery-required' };
            }
            if (result?.status === 'unavailable' && acceptedConsentProvider()?.trackSiblingConsentRequests === true) {
              current?.acceptedConsent?.wake();
            }
            if (!addressed && result?.status === 'unavailable' && previousDigest === undefined) forgetIntent(intent);
            return { status: 'unavailable' };
          }
        }
      }
      let item;
      try {
        const outgoing = await store.transaction(tx => withinCurrentPair(tx, () =>
          tx.readOutgoingHistory?.({ profileId, peerId: slot.peerId, messageId: intent.messageId, nowMs: now() })));
        if (outgoing?.direction === 'outgoing' && outgoing.messageId === intent.messageId) {
          [item] = projectPage({ items: [outgoing], nextCursor: null }, false, 'delivery').payload.items;
        }
      } catch (error) {
        if (error instanceof ConversationSendRevoked) throw error;
        // An already committed queue entry remains valid if its timeline projection is unavailable.
      }
      await checkIdentity();
      if (addressed && recoveringEarlierSend) {
        await scopedStore.transaction(tx => tx.removeState(alternateTextIntentNamespace, slot.key));
        sendIntents.delete(choice.key);
        slot[choiceKey] = undefined;
      }
      return {
        status: recoveringEarlierSend ? 'recovered' : relayTTLUnsupported
          ? 'queued-relay-incompatible' : 'queued', messageId: intent.messageId,
        ...(item && { item }),
        sendToken: addressed ? slot.token :
          issueSendToken(profileId, slot.peerId, slot.friendSinceMs, slot.pairRevision, true, slot.temporaryTextOnly),
      };
    } catch (error) {
      if (!sendCurrent()) return { status: 'locked' };
      if (error instanceof ConversationSendRevoked) return { status: error.status };
      // Preserve the intent if its exact commit could not be determined.
      return { status: 'unavailable' };
    } finally {
      if (sending === controller) sending = undefined;
    }
  }

  async function readDraftRestoreDevice(profileId) {
    // The device credential gate can itself need the protected writer.
    try {
      const deviceId = await messaging?.outbox?.getDeviceId({ profileId });
      if (typeof deviceId === 'string' && profilePattern.test(deviceId)) return deviceId;
    } catch { /* History stays available without draft recovery. */ }
    return undefined;
  }

  async function readDeliveryStatuses(lease, request, epoch) {
    const { store, profileId } = lease;
    const scope = deliverySlot;
    if (!scope || scope.token !== request.token || scope.peerId !== request.peerId || scope.profileId !== profileId) {
      return { status: 'invalid-request' };
    }
    const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
    const page = await store.transaction(async tx => {
      if (!allowed(epoch) || deliverySlot !== scope) return { status: 'locked' };
      const pair = await readCurrentFriend(tx, pairs, profileId, scope.peerId);
      if (!pair || pair.friendSinceMs !== scope.friendSinceMs || pair.revision !== scope.pairRevision) return { status: 'none' };
      if (typeof tx.readOutgoingHistoryDelivery !== 'function') return { status: 'unavailable' };
      const currentPair = { friendSinceMs: pair.friendSinceMs, pairRevision: pair.revision };
      const items = [];
      const nowMs = now();
      const pendingText = await listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId });
      for (const messageId of request.messageIds) {
        if (!allowed(epoch)) return { status: 'locked' };
        const item = await tx.readOutgoingHistoryDelivery({ profileId, peerId: scope.peerId, messageId, nowMs,
          ...(typeof messaging?.outbox?.getDeviceId === 'function' && { currentPair }) });
        if (item === null) continue;
        if (item?.messageId !== messageId) throw new Error('Invalid outgoing Friends delivery status');
        const galleryDelivery = typeof tx.getState === 'function' && await readDMOutgoingGalleryDelivery(tx, { profileId, peerId: scope.peerId, messageId });
        const sending = item.deliveryStatus === 'queued' && !item.waitingForDevices &&
          [lease.outbox?.transmissions, lease.fileOutbox?.transmissions].some(transmissions => transmissions &&
            [...transmissions].some(attempt => attempt.peerId === scope.peerId && attempt.messageId === messageId &&
              attempt.pairRevision === scope.pairRevision && attempt.requireCurrent() === true));
        const projected = { messageId, ...projectDeliveryFacts(item), ...(galleryDelivery && { galleryDelivery }),
          ...(sending && { sending: true }) };
        const pending = item.deliveryStatus === 'queued' && item.waitingForDevices && pendingText.find(intent =>
          intent.messageId === messageId && intent.peerProfileId === scope.peerId &&
          intent.friendSinceMs === scope.friendSinceMs && intent.pairRevision === scope.pairRevision && !intent.temporaryRoom);
        if (pending) projected[draftRestoreCandidate] = pending.localDeviceId;
        items.push(projected);
      }
      return allowed(epoch) ? { status: 'ready', items } : { status: 'locked' };
    });
    if (page.status !== 'ready' || !page.items.some(item => item.canRetryText) ||
        typeof messaging?.textRetryRoutesReady !== 'function') return page;
    const live = () => current === lease && deliverySlot === scope && allowed(epoch);
    const retryRoutesReady = await runRequestJob(lease, epoch, ({ store: storage, signal, requireCurrent }) =>
      messaging.textRetryRoutesReady({ storage, profileId, peerId: scope.peerId, expectedPairRevision: scope.pairRevision,
        friendSinceMs: scope.friendSinceMs, signal, requireCurrent: () => live() && requireCurrent() })).catch(() => false);
    return live() ? { ...page, retryRoutesReady: retryRoutesReady === true } : { status: 'locked' };
  }

  function issueReadToken(profileId, peerId, friendSinceMs, through) {
    const token = randomBytes(16).toString('hex');
    readTokens.set(token, { profileId, peerId, friendSinceMs, through });
    if (readTokens.size > maxReadTokens) readTokens.delete(readTokens.keys().next().value);
    return token;
  }

  function updateCursorFor(scope, after, inboxThrough, interactiveAfter, receiptAfter, mutationAfter) {
    for (const [cursor, position] of scope.cursors) {
      if (position.after === after && position.inboxThrough === inboxThrough && position.interactiveAfter === interactiveAfter &&
          position.receiptAfter === receiptAfter && position.mutationAfter === mutationAfter) return cursor;
    }
    const cursor = randomBytes(16).toString('hex');
    scope.cursors.set(cursor, { after, inboxThrough, interactiveAfter, receiptAfter, mutationAfter });
    if (scope.cursors.size > maxUpdateCursors) scope.cursors.delete(scope.cursors.keys().next().value);
    return cursor;
  }

  function readConversationUpdates(store, profileId, request, epoch, deviceId) {
    const scope = deliverySlot;
    if (!scope || scope.token !== request.token || scope.peerId !== request.peerId || scope.profileId !== profileId) {
      return { status: 'invalid-request' };
    }
    const position = scope.cursors?.get(request.updateCursor);
    if (!position) return { status: 'invalid-request' };
    const { peerId, friendSinceMs } = scope;
    const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
    return store.transaction(async tx => {
      if (!allowed(epoch) || deliverySlot !== scope) return { status: 'locked' };
      const pair = await readCurrentFriend(tx, pairs, profileId, peerId);
      if (!pair || pair.friendSinceMs !== friendSinceMs || pair.revision !== scope.pairRevision) return { status: 'none' };
      if (typeof tx.readConversationTimelineUpdates !== 'function') return { status: 'unavailable' };
      const downloadPair = { pairRevision: pair.revision, friendSinceMs: pair.friendSinceMs };
      const delta = await tx.readConversationTimelineUpdates({ profileId, peerId, after: position.after,
        limit: pageSize, nowMs: now(), downloadPair });
      const { head, readThrough, firstUnread = head > readThrough ? readThrough + 1 : null } =
        await tx.readIncomingUnread({ profileId, peerId });
      if (!Number.isSafeInteger(delta?.through) || delta.through < position.after ||
          typeof delta.hasMore !== 'boolean' || delta.inboxHead !== head || position.inboxThrough > head) {
        throw new Error('Invalid Friends conversation update');
      }
      const projected = projectPage({ items: delta.items, nextCursor: null }, false, 'delivery', canRequestAttachmentRecovery());
      const { payload } = await includeProtectedHistory(tx, { profileId, peerId, epoch, deviceId }, projected);
      let interactiveAfter = position.interactiveAfter;
      let interactiveHasMore = false;
      let receiptAfter = position.receiptAfter;
      let receiptHasMore = false;
      let mutationAfter = position.mutationAfter;
      let mutationHasMore = false;
      let removedTextMessages;
      let changedItems;
      if (interactiveAfter !== undefined) {
        const changes = await tx.readConversationInteractiveUpdates({
          profileId, peerId, after: interactiveAfter, limit: pageSize, nowMs: now(),
        });
        if (!Number.isSafeInteger(changes?.through) || changes.through < interactiveAfter ||
            typeof changes.hasMore !== 'boolean' || (changes.hasMore && changes.through === interactiveAfter)) {
          throw new Error('Invalid Friends interactive history revision');
        }
        const changed = projectPage({ items: changes.items, nextCursor: null }, false, 'delivery');
        await includeProtectedHistory(tx, { profileId, peerId, epoch, deviceId }, changed);
        changedItems = changed.payload.items;
        interactiveAfter = changes.through;
        interactiveHasMore = changes.hasMore;
      }
      if (receiptAfter !== undefined) {
        const changes = await tx.readConversationReadReceiptUpdates({ profileId, peerId, after: receiptAfter, limit: pageSize, nowMs: now() });
        if (!Number.isSafeInteger(changes?.through) || changes.through < receiptAfter ||
            typeof changes.hasMore !== 'boolean' || (changes.hasMore && changes.through === receiptAfter)) {
          throw new Error('Invalid Friends read receipt history revision');
        }
        const changed = projectPage({ items: changes.items, nextCursor: null }, false, 'delivery');
        changedItems = [...(changedItems ?? []), ...changed.payload.items];
        receiptAfter = changes.through;
        receiptHasMore = changes.hasMore;
      }
      if (mutationAfter !== undefined) {
        const changes = await tx.readConversationTextMutationUpdates({ profileId, peerId, after: mutationAfter, limit: pageSize, nowMs: now() });
        if (!Number.isSafeInteger(changes?.through) || changes.through < mutationAfter ||
            typeof changes.hasMore !== 'boolean' || (changes.hasMore && changes.through === mutationAfter) ||
            !Array.isArray(changes.removed)) throw new Error('Invalid Friends text mutation history revision');
        const changed = projectPage({ items: changes.items, nextCursor: null }, false, 'delivery');
        changedItems = [...(changedItems ?? []), ...changed.payload.items];
        removedTextMessages = changes.removed;
        mutationAfter = changes.through;
        mutationHasMore = changes.hasMore;
      }
      if (request.attachmentMessageIds && typeof tx.readIncomingFileDownloadHistoryItem === 'function') {
        const attachmentUpdates = [];
        const nowMs = now();
        for (const messageId of request.attachmentMessageIds) {
          if (!allowed(epoch) || deliverySlot !== scope) return { status: 'locked' };
          const item = await tx.readIncomingFileDownloadHistoryItem({ profileId, peerId, messageId, nowMs, downloadPair });
          if (item) attachmentUpdates.push(item);
        }
        const page = projectPage({ items: attachmentUpdates, nextCursor: null }, false, false, canRequestAttachmentRecovery());
        const { payload: attachments } = await includeProtectedHistory(tx, { profileId, peerId, epoch, deviceId }, page);
        changedItems = [...(changedItems ?? []), ...attachments.items];
      }
      if (!Array.isArray(delta.coverage)) throw new Error('Missing Friends conversation update coverage');
      const coverage = conversationCoverage(delta, payload.items);

      // Deltas cover ascending inbox sequences after the original open. Any
      // older gap must still be proved by ordinary pagination or already read.
      let inboxThrough = Math.max(position.inboxThrough, readThrough);
      for (const sequence of [...coverage].reverse()) {
        if (sequence > head) throw new Error('Invalid Friends conversation update coverage');
        if (sequence <= inboxThrough) continue;
        if (sequence !== inboxThrough + 1) throw new Error('Incomplete Friends conversation update coverage');
        inboxThrough = sequence;
      }
      if (!allowed(epoch) || deliverySlot !== scope) return { status: 'locked' };
      const result = { status: 'ready', items: payload.items,
        updateCursor: updateCursorFor(scope, delta.through, inboxThrough, interactiveAfter, receiptAfter, mutationAfter),
        hasMore: delta.hasMore || interactiveHasMore || receiptHasMore || mutationHasMore,
        ...(removedTextMessages?.length > 0 && { removedTextMessages }),
        ...(changedItems?.length > 0 && { changedItems }) };
      if (firstUnread !== null && firstUnread <= inboxThrough && inboxThrough > scope.initialInboxHead) {
        result.unreadFrom = firstUnread;
        if (scope.initialCovered || readThrough >= scope.initialInboxHead || firstUnread > scope.initialInboxHead) {
          result.readToken = issueReadToken(profileId, peerId, friendSinceMs, inboxThrough);
        }
      }
      return result;
    });
  }

  function changeHistory(store, profileId, request, epoch, operation) {
    const { peerId, messageId } = request;
    if (peerId === profileId) return { status: 'invalid-request' };
    return store.transaction(async tx => {
      if (!allowed(epoch)) return { status: 'locked' };
      const confirmed = await readIdentity();
      if (!allowed(epoch) || confirmed?.profileId !== profileId) return { status: 'locked' };
      let result;
      if (operation === 'bookmark') {
        const { bookmarked } = request;
        const updated = await tx.setIncomingBookmark({ profileId, peerId, messageId, bookmarked,
          ...(request.outgoing && { outgoing: true }) });
        result = updated ? { status: 'updated', bookmarked } : { status: 'none' };
      } else if (operation === 'clear') {
        const options = { profileId, peerId, mayContinue: () => allowed(epoch) };
        if (request.conversation) {
          if (typeof tx.clearConversationHistory !== 'function') return { status: 'unavailable' };
          await tx.clearConversationHistory(options);
        } else await tx.clearIncomingHistory(options);
        result = { status: 'cleared' };
      } else if (request.outgoing) {
        if (typeof tx.removeOutgoingHistory !== 'function') return { status: 'unavailable' };
        const removed = await tx.removeOutgoingHistory({ profileId, peerId, messageId });
        result = { status: removed ? 'removed' : 'none' };
      } else {
        const removed = await tx.removeIncomingHistory({ profileId, peerId, messageId });
        result = { status: removed ? 'removed' : 'none' };
      }
      await verifyBeforeCommit(profileId, epoch);
      return result;
    });
  }

  function notificationPreferences(store, profileId, request, epoch, setting) {
    const { peerId } = request;
    if (peerId === profileId) return { status: 'invalid-request' };
    async function preferencesInTransaction(tx) {
      const nowMs = now();
      const global = peerId === null ? null : await readNotificationPreferences(tx, { profileId, peerId: null, nowMs });
      if (!allowed(epoch)) return { status: 'locked' };
      const preferences = setting
        ? await writeNotificationPreferences(tx, { profileId, ...request, nowMs })
        : await readNotificationPreferences(tx, { profileId, peerId, nowMs });
      const result = { status: setting ? 'updated' : 'ready', preferences };
      if (global) result.effective = resolveFriendsNotificationPreferences(global, preferences, nowMs);
      return result;
    }
    if (setting && peerId !== null) return updateFriend(store, profileId, peerId, epoch, preferencesInTransaction);
    return store.transaction(async tx => {
      if (!allowed(epoch)) return { status: 'locked' };
      if (setting) {
        const confirmed = await readIdentity();
        if (!allowed(epoch) || confirmed?.profileId !== profileId) return { status: 'locked' };
      }
      const result = await preferencesInTransaction(tx);
      if (setting) await verifyBeforeCommit(profileId, epoch);
      return result;
    });
  }

  async function readNotificationPolicy(tx, profileId, pairs, target, canRead) {
    if (!canRead()) return null;
    const { peerId, messageId, friendSinceMs, pairRevision, kind } = target;
    const pair = await readCurrentFriend(tx, pairs, profileId, peerId);
    if (!pair || pair.friendSinceMs !== friendSinceMs || pair.revision !== pairRevision) return null;
    const unread = kind === undefined ? await tx.hasUnreadIncomingText?.({ profileId, peerId, messageId })
      : await tx.hasUnreadIncomingNotification?.({ profileId, peerId, messageId, kind });
    if (unread !== true) return null;
    const nowMs = now();
    const global = await readNotificationPreferences(tx, { profileId, peerId: null, nowMs });
    const peer = await readNotificationPreferences(tx, { profileId, peerId, nowMs });
    const effective = resolveFriendsNotificationPreferences(global, peer, nowMs);
    return effective.mode === 'off' || effective.muteUntilMs !== null ? null : { silent: effective.mode === 'silent' };
  }

  async function readNotificationTargetFromLease(lease, target, canRead, includeMarkRead = false) {
    if (lease?.profileId !== target.profileId || !canRead() || (await readIdentity())?.profileId !== target.profileId) return null;
    const { store, profileId } = lease;
    const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
    const policy = await store.transaction(async tx => {
      const currentPolicy = await readNotificationPolicy(tx, profileId, pairs, target, canRead);
      if (!currentPolicy || !includeMarkRead) return currentPolicy;
      const { peerId, messageId } = target;
      const canMarkRead = target.kind === undefined && typeof tx.markIncomingNotificationRead === 'function' &&
        await tx.hasUnreadIncomingText({ profileId, peerId, messageId, firstOnly: true }) === true;
      return { ...currentPolicy, canMarkRead };
    });
    return policy && canRead() && (await readIdentity())?.profileId === profileId && canRead() ? policy : null;
  }

  function validNotificationTarget(target) {
    return target && [target.profileId, target.peerId, target.messageId].every(value =>
      typeof value === 'string' && profilePattern.test(value)) && target.peerId !== target.profileId &&
      (target.kind === undefined || target.kind === 'attachment' || target.kind === 'interactive') &&
      [target.friendSinceMs, target.pairRevision].every(value => Number.isSafeInteger(value) && value > 0);
  }

  async function readNotificationTarget(target, includeMarkRead = false) {
    if (!validNotificationTarget(target)) return null;
    const epoch = revision;
    try {
      const lease = current?.profileId === target.profileId ? current : await acquireAttachmentStore(epoch, target.profileId);
      return await readNotificationTargetFromLease(lease, target, () => allowed(epoch) && current === lease, includeMarkRead);
    } catch { return null; }
  }

  async function markNotificationRead(target, stillCurrent) {
    const epoch = revision;
    const lease = current;
    if (!validNotificationTarget(target) || target.kind !== undefined || typeof stillCurrent !== 'function' ||
        lease?.profileId !== target.profileId) return false;
    const { profileId, peerId, messageId, friendSinceMs } = target;
    const canRead = () => current === lease && allowed(epoch) && stillCurrent() === true;
    const requireCurrent = () => { if (!canRead()) throw new Error('Friends notification action revoked'); };
    try {
      if (!canRead() || (await readIdentity())?.profileId !== profileId) return false;
      const pairs = new FriendsPairStore({ storage: lease.store, localProfileId: profileId });
      const marked = await lease.store.transaction(async tx => {
        if (!await readNotificationPolicy(tx, profileId, pairs, target, canRead) || !canRead() ||
            !await tx.markIncomingNotificationRead?.({ profileId, peerId, messageId, readReceiptFriendSinceMs: friendSinceMs })) return false;
        await verifyBeforeCommit(profileId, epoch);
        return true;
      }, requireCurrent);
      if (!marked) return false;
      if (canRead() && acceptedConsentProvider()?.sendReadReceipts === true) lease.acceptedConsent?.wake();
      if (onBadgeChanged) void Promise.resolve().then(() => onBadgeChanged()).catch(() => {});
      return true;
    } catch { return false; }
  }

  function readReceiptPreferences(store, profileId, request, epoch, setting) {
    const { peerId, mode } = request;
    async function preferencesInTransaction(tx) {
      const scope = { profileId, peerId };
      const saved = setting ? await writeFriendsReadReceiptPreference(tx, { ...scope, mode })
        : await readFriendsReadReceiptPreference(tx, scope);
      const effective = await resolveFriendsReadReceiptPreference(tx, scope);
      return { status: setting ? 'updated' : 'ready', mode: saved, effective: effective === 'on' };
    }
    if (peerId !== null) return updateFriend(store, profileId, peerId, epoch, preferencesInTransaction);
    return store.transaction(async tx => {
      const confirmed = await readIdentity();
      if (!allowed(epoch) || confirmed?.profileId !== profileId) return { status: 'locked' };
      const result = await preferencesInTransaction(tx);
      if (setting) await verifyBeforeCommit(profileId, epoch);
      return result;
    });
  }

  function invalidateBookmarks(peerId) {
    for (const [token, binding] of bookmarkCursors) {
      if (binding.peerId === peerId) bookmarkCursors.delete(token);
    }
  }

  async function readHistoryDevice(profileId, epoch) {
    if (typeof readRelaySelectionDevice !== 'function') return null;
    try {
      const device = await readRelaySelectionDevice(profileId);
      return allowed(epoch) && device?.profileId === profileId &&
        typeof device.deviceId === 'string' && profilePattern.test(device.deviceId) ? device : null;
    } catch { return null; }
  }

  async function readConfirmedConversation(store, options, request, seek, epoch, resume) {
    const { profileId } = options;
    // Relay signing can hold the device credential gate while it checks this
    // database. Resolve the local device before the protected writer opens.
    const device = await readHistoryDevice(profileId, epoch);
    if (!allowed(epoch)) return { status: 'locked' };
    const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
    return store.transaction(async tx => {
      if (!allowed(epoch)) return { status: 'locked' };
      const selection = resume ? readLastConversation(await tx.getState(lastConversationNamespace, profileId)) : request;
      if (!selection || selection.peerId === profileId) return { status: resume ? 'none' : 'invalid-request' };
      if (!allowed(epoch)) return { status: 'locked' };

      const { peerId } = selection;
      const pair = await readCurrentFriend(tx, pairs, profileId, peerId);
      if (!pair || (resume && selection.friendSinceMs !== pair.friendSinceMs)) return { status: 'none' };
      const { friendSinceMs } = pair;
      if (seek && seek.friendSinceMs !== friendSinceMs) return { status: 'invalid-request' };
      if (!allowed(epoch)) return { status: 'locked' };
      const hidden = await pairs.readHiddenFromTransaction(tx, profileId, peerId, friendSinceMs);
      if (!allowed(epoch)) return { status: 'locked' };
      if (hidden && resume) return { status: 'none' };
      const alias = await pairs.readAliasFromTransaction(tx, profileId, peerId);
      if (!allowed(epoch)) return { status: 'locked' };
      const identityConfirmed = !seek && await pairs.readIdentityConfirmationFromTransaction(tx, profileId, peerId);
      if (!allowed(epoch)) return { status: 'locked' };
      const favorite = await pairs.readFavoriteFromTransaction(tx, profileId, peerId);
      if (!allowed(epoch)) return { status: 'locked' };
      let unread = seek?.unread ?? null;
      let updateHead = null;
      if (!seek) {
        const { head, readThrough, firstUnread = head > readThrough ? readThrough + 1 : null } =
          await tx.readIncomingUnread({ profileId, peerId });
        if (firstUnread !== null) unread = { head, unreadFrom: firstUnread, nextSequence: head };
        if (typeof tx.readConversationTimelineHead === 'function' &&
            typeof tx.readConversationTimelineUpdates === 'function') {
          updateHead = await tx.readConversationTimelineHead({ profileId, peerId });
          if (!Number.isSafeInteger(updateHead?.head) || updateHead.head < 0 || updateHead.inboxHead !== head) {
            throw new Error('Invalid Friends conversation update head');
          }
          if (interactiveHistoryLimits && typeof tx.readConversationInteractiveHead === 'function' &&
              typeof tx.readConversationInteractiveUpdates === 'function') {
            const interactiveHead = await tx.readConversationInteractiveHead({ profileId, peerId });
            if (!Number.isSafeInteger(interactiveHead) || interactiveHead < 0) {
              throw new Error('Invalid Friends interactive history head');
            }
            updateHead = { ...updateHead, interactiveHead };
          }
          if (typeof tx.readConversationReadReceiptHead === 'function' && typeof tx.readConversationReadReceiptUpdates === 'function') {
            const receiptHead = await tx.readConversationReadReceiptHead({ profileId, peerId });
            if (!Number.isSafeInteger(receiptHead) || receiptHead < 0) throw new Error('Invalid Friends read receipt history head');
            updateHead = { ...updateHead, receiptHead };
          }
          if (typeof tx.readConversationTextMutationHead === 'function' && typeof tx.readConversationTextMutationUpdates === 'function') {
            const mutationHead = await tx.readConversationTextMutationHead({ profileId, peerId });
            if (!Number.isSafeInteger(mutationHead) || mutationHead < 0) throw new Error('Invalid Friends text mutation history head');
            updateHead = { ...updateHead, mutationHead };
          }
        }
      }
      if (!allowed(epoch)) return { status: 'locked' };
      const useTimeline = options.cursor === null || usesTimelineCursor(options.cursor);
      const downloadPair = { pairRevision: pair.revision, friendSinceMs };
      const timeline = useTimeline && typeof tx.readConversationTimeline === 'function'
        ? await tx.readConversationTimeline({ ...options, peerId, nowMs: now(), downloadPair, mayRead: () => allowed(epoch) }) : null;
      if (usesTimelineCursor(options.cursor) && !timeline) throw new Error('Friends conversation timeline is unavailable');
      const page = timeline ?? await tx.readIncomingHistory({ ...options, peerId, nowMs: now(), downloadPair, includeCoverage: true });
      const projected = projectPage(page, false, timeline === null ? false : 'delivery', canRequestAttachmentRecovery());
      const { payload, cursor } = await includeProtectedHistory(tx, { profileId, peerId, epoch, deviceId: device?.deviceId }, projected);
      if (!allowed(epoch)) return { status: 'locked' };
      const draft = seek ? null : await pairs.readDraftFromTransaction(tx, profileId, peerId, friendSinceMs);
      if (!allowed(epoch)) return { status: 'locked' };
      if (!resume && !seek) {
        const confirmed = await readIdentity();
        if (!allowed(epoch) || confirmed?.profileId !== profileId) return { status: 'locked' };
        await tx.putState(lastConversationNamespace, profileId, encodeLastConversation(peerId, friendSinceMs));
        if (!allowed(epoch)) throw new Error('Friends conversation selection revoked');
      }
      const { snapshot, markThrough } = coverUnread(unread, conversationCoverage(page, payload.items));
      const reply = { peerId, ...payload };
      if (typeof tx.readConversationTimeline === 'function') reply.outgoingHistory = true;
      if (alias !== null) reply.alias = alias;
      if (identityConfirmed) reply.identityConfirmed = true;
      if (favorite) reply.favorite = true;
      if (hidden) reply.hidden = true;
      if (draft !== null) reply.draft = draft;
      if (snapshot) reply.unreadFrom = snapshot.unreadFrom;
      if (!seek && messaging?.profileExchange && typeof readOwnProfileDetails === 'function') reply.profileExchange = true;
      if (!seek && typeof messaging?.stage === 'function' && typeof readRelaySelectionMissing === 'function') {
        try {
          const route = await readRelaySelectionMissing(tx, { profileId, peerId, device, requireCurrent: () => allowed(epoch) });
          if (route === true) reply.deliveryRouteMissing = true;
          if (route === 'temporary-text') reply.temporaryTextOnly = true;
        } catch { /* Unverified selection does not make local history unavailable. */ }
        if (!allowed(epoch)) return { status: 'locked' };
      }
      const canReply = typeof messaging?.authorizeReply === 'function' && typeof tx.hasOutgoingReplyTarget === 'function';
      return { payload: reply, cursor, friendSinceMs, pairRevision: pair.revision, unread: snapshot, markThrough, updateHead, canReply };
    });
  }

  async function readLocalPeers(tx, profileId, cursor, incomingOnly) {
    const archive = projectConversations(await tx.listIncomingConversations({ profileId, cursor, limit: 1 }));
    if (incomingOnly || typeof tx.readConversationTimeline !== 'function' || typeof tx.listFriendsPairPeers !== 'function') return archive;
    // Merge the two descending scans. An empty archive page can still mark a
    // scanned peer, so its boundary must be compared before advancing either.
    const pairs = await tx.listFriendsPairPeers(profileId, cursor ?? '', 2);
    const archivedPeer = archive.payload.peers[0];
    const archiveBoundary = archivedPeer ?? archive.cursor ?? '';
    const firstPair = pairs[0] ?? '';
    const next = archiveBoundary > firstPair ? archiveBoundary : firstPair;
    if (!next) return archive;
    const peers = next === archivedPeer || next === firstPair ? [next] : [];
    const hasMore = archive.cursor !== null || (!!archiveBoundary && archiveBoundary < next) ||
      (!!firstPair && firstPair < next) || pairs.length > 1;
    return { payload: { peers }, cursor: hasMore ? next : null, fromInbox: next === archivedPeer };
  }

  async function readLocalHistory(tx, input, incomingOnly = false) {
    const { profileId, peerId, cursor, includeReceivedAt } = input;
    const mixed = !incomingOnly && peerId !== profileId && typeof tx.readConversationTimeline === 'function';
    if (mixed && (cursor === null || usesTimelineCursor(cursor))) {
      const timeline = await tx.readConversationTimeline({ ...input, nowMs: now(), localOnly: true });
      if (timeline) return projectPage(timeline, includeReceivedAt, 'local');
    }
    if (usesTimelineCursor(cursor)) throw new Error('Friends local timeline is unavailable');
    return projectPage(await tx.readIncomingHistory(input), includeReceivedAt, mixed ? 'local' : false);
  }

  async function readHistoryAttachmentPresentation(tx, { profileId, peerId, deviceId }, row) {
    if (row.attachmentGroup || row.attachmentThumbnailAvailable === true) {
      return { group: row.attachmentGroup, hasThumbnail: row.attachmentThumbnailAvailable === true };
    }
    if (typeof tx.getState !== 'function' || (row.attachment?.kind !== 'image' && row.attachment?.kind !== 'video')) return {};
    const selection = { profileId, peerId, messageId: row.messageId, deviceId };
    const incoming = row.direction !== 'outgoing' && typeof tx.readIncomingFileLocator === 'function'
      ? await readStoredDMIncomingFilePresentation(tx, selection) : null;
    const group = row.direction === 'outgoing' ? await readStoredDMOutgoingFileGroup(tx, selection) : incoming?.group;
    return { hasThumbnail: incoming?.hasThumbnail === true, group: group && projectFriendsGalleryDescriptor(group) };
  }

  async function includeProtectedHistory(tx, { profileId, peerId, epoch, deviceId }, page) {
    if (typeof tx.getState !== 'function') return page;
    const pendingText = page.payload.items.some(row => row.direction === 'outgoing' && row.waitingForDevices)
      ? await listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId }) : [];
    const pendingPair = pendingText.length ? await readCurrentFriend(tx,
      new FriendsPairStore({ storage: current.store, localProfileId: profileId }), profileId, peerId) : null;
    const includeInteractive = interactiveHistoryLimits && typeof tx.readInboxActivityHead === 'function';
    const requireCurrent = () => allowed(epoch);
    for (const row of page.payload.items) {
      if (!requireCurrent()) break;
      if (row.direction === 'outgoing' && row.deliveryStatus === 'queued' && row.waitingForDevices && !row.attachment) {
        const pending = pendingText.find(intent => intent.messageId === row.messageId && intent.peerProfileId === peerId &&
          intent.friendSinceMs === pendingPair?.friendSinceMs && intent.pairRevision === pendingPair?.revision && !intent.temporaryRoom &&
          intent.createdAtMs === row.sentAtMs && intent.text === row.text);
        if (pending) row[draftRestoreCandidate] = pending.localDeviceId;
      }
      if (row.attachment?.kind === 'image' || row.attachment?.kind === 'video') {
        const { group: attachmentGroup, hasThumbnail } = await readHistoryAttachmentPresentation(tx, { profileId, peerId, deviceId }, row);
        if (hasThumbnail && requireCurrent()) row.attachmentThumbnailAvailable = true;
        if (attachmentGroup && requireCurrent()) {
          row.attachmentGroup = attachmentGroup;
          if (row.direction === 'outgoing' && row.deliveryStatus !== undefined) {
            const galleryDelivery = await readDMOutgoingGalleryDelivery(tx, { profileId, peerId, messageId: row.messageId });
            if (galleryDelivery && requireCurrent()) row.galleryDelivery = galleryDelivery;
          }
        }
      }
      if (!includeInteractive) continue;
      try {
        const interactive = await readFriendsInteractiveHistorySnapshot(tx, {
          profileId, peerId, row, limits: interactiveHistoryLimits, requireCurrent,
          localDeviceId: current?.profileId === profileId ? current.interactiveOutbox?.deviceId : undefined,
        });
        if (interactive && requireCurrent()) row.interactive = interactive;
      } catch (error) {
        if (!requireCurrent()) break;
        if (error?.code !== 'DM_INTERACTIVE_ADMISSION_INVALID' && error?.code !== 'FRIENDS_INTERACTIVE_JOURNAL_INVALID') throw error;
        // A bad interactive record cannot disclose a partial projection or
        // make the rest of the already authorized history inaccessible.
      }
    }
    return page;
  }

  async function readArchiveList(tx, { profileId, cursor, limit }, epoch) {
    if (typeof tx.scanArchivedOutgoing !== 'function' || typeof tx.listFriendsPairPeers !== 'function') return null;
    const position = cursor && typeof cursor === 'object' ? { ...cursor }
      : { before: cursor, candidate: null, historyBefore: null, exhausted: false };
    const peers = [];
    for (let checks = 0; checks < limit && allowed(epoch); checks++) {
      if (position.candidate === null) {
        if (position.exhausted) break;
        const page = await readLocalPeers(tx, profileId, position.before, false);
        position.before = page.cursor;
        position.exhausted = page.cursor === null;
        const candidate = page.payload.peers[0];
        if (candidate === undefined) continue;
        if (page.fromInbox) {
          peers.push(candidate);
          continue;
        }
        position.candidate = candidate;
      }
      const evidence = await tx.scanArchivedOutgoing({ profileId, peerId: position.candidate, cursor: position.historyBefore });
      if (evidence.found) peers.push(position.candidate);
      position.historyBefore = evidence.nextCursor;
      if (evidence.nextCursor === null) position.candidate = null;
    }
    return { payload: { peers, outgoingHistory: true }, cursor: position.exhausted && position.candidate === null ? null : position };
  }

  async function readPage(request, epoch, operation) {
    try {
      await closure;
      if (!allowed(epoch)) return revokedStatus(epoch);
      const profileId = (await readIdentity())?.profileId;
      if (!allowed(epoch)) return revokedStatus(epoch);
      const candidateStore = operation === 'relay-candidate-store';
      if ((operation === 'attachment-store' || candidateStore) && request.expectedProfileId !== undefined &&
          profileId !== request.expectedProfileId) return { status: 'locked' };
      if (profileId === undefined) {
        void revoke();
        return { status: 'identity-required' };
      }
      if (typeof profileId !== 'string' || !profilePattern.test(profileId)) throw new Error('Invalid Friends profile');

      if (current && current.profileId !== profileId) {
        cursors.clear();
        searchCursors.clear();
        bookmarkCursors.clear();
        readTokens.clear();
        draftTokens.clear();
        clearRelayDiagnostics();
        clearRelayCandidates();
        relationshipTokens.clear();
        requestTokens.clear();
        localRequestTokens.clear();
        sendIntents.clear();
        autoRouteSuccesses.clear();
        discardPendingDraft();
        revokeSend();
        clearAttachmentAudience();
        deliverySlot = undefined;
        await retireCurrentStore();
        if (!allowed(epoch)) return revokedStatus(epoch);
      }
      let scopedCursors = cursors;
      if (operation === 'search') scopedCursors = searchCursors;
      if (operation === 'bookmarks') scopedCursors = bookmarkCursors;
      const seek = request.cursor === null ? null : scopedCursors.get(request.cursor);
      if (request.cursor !== null && (!seek || seek.profileId !== profileId || seek.operation !== operation ||
          seek.peerId !== request.peerId || (operation === 'search' && seek.searchKey !== request.searchKey) ||
          (request.query !== undefined && seek.directoryQuery !== request.query) ||
          (operation === 'friends' && (seek.hiddenOnly !== request.hiddenOnly || seek.onlineOnly !== request.onlineOnly)))) {
        return { status: 'invalid-request' };
      }
      const mark = operation === 'mark' ? readTokens.get(request.token) : null;
      if (operation === 'mark' && (!mark || mark.profileId !== profileId)) return { status: 'invalid-request' };
      const draft = operation === 'draft' ? draftTokens.get(request.token) : null;
      if (operation === 'draft' && (!draft || draft.profileId !== profileId || draft.peerId !== request.peerId)) {
        return { status: 'invalid-request' };
      }
      if (operation === 'badge-store' && !request.canRead()) return { status: 'locked' };
      if (operation === 'bookmarks' && request.peerId === profileId) return { status: 'invalid-request' };
      if ((operation === 'delivery-status' || operation === 'conversation-updates') && !current) {
        return { status: 'invalid-request' };
      }

      if (!current) {
        let store;
        try {
          store = await openStore(profileId);
        } catch (error) {
          if (operation !== 'initialize' || error?.code !== 'DM_STORAGE_UNINITIALIZED' ||
              typeof initializeStore !== 'function') throw error;
          if (!allowed(epoch)) return revokedStatus(epoch);
          const confirmed = await readIdentity();
          if (!allowed(epoch) || confirmed?.profileId !== profileId) return revokedStatus(epoch);
          store = await initializeStore(profileId);
        }
        if (!allowed(epoch)) {
          await closeStore(store);
          return revokedStatus(epoch);
        }
        if (!store) return { status: 'unavailable' };
        current = { profileId, store };
        initializeTypingPriority(current, epoch);
        const confirmed = await readIdentity();
        if (!allowed(epoch) || confirmed?.profileId !== profileId) return revokedStatus(epoch);
        if (operation !== 'signal-setup-store' && !candidateStore) wakeMediaCleanup(current, epoch);
      }
      if (operation === 'signal-setup-store') return { status: 'signal-setup-store', lease: current };
      if (candidateStore) return { status: 'relay-candidate-store', lease: current };
      startOutbox(current, epoch);
      startOutbox(current, epoch, 'fileOutbox');
      startOutbox(current, epoch, 'interactiveOutbox');
      startInbox(current, epoch);
      if (!current.requestOutbox) wakeRequestOutbox(current, epoch);
      startFirstContactOutbox(current, epoch);
      startRequestReceivers(current, epoch);
      startAcceptedConsent(current, epoch);
      startConsentRevocations(current, epoch);
      if (operation === 'outbox-resume') {
        wakeMediaCleanup(current, epoch);
        current.outbox?.worker?.resume();
        current.fileOutbox?.worker?.wake();
        current.interactiveOutbox?.worker?.wake();
        current.firstContactOutbox?.wake();
        wakeRequestOutbox(current, epoch);
        current.firstContactReceiver?.wake();
        current.requestResponseReceiver?.wake();
        current.alternateConsentWorker?.wake();
        current.acceptedConsent?.wake();
        current.temporaryConsent?.wake();
        current.consentRevocations?.wake();
        current.peerClosureControl?.wake();
        return { status: 'ready' };
      }
      if (operation === 'attachment-store') return { status: 'attachment-store', lease: current };
      if (operation === 'badge-store') {
        return request.canRead() ? { status: 'badge-store', lease: current } : { status: 'locked' };
      }
      if (operation === 'initialize') return { status: 'initialized' };
      const directory = operation === 'friends' || operation === 'requests' || operation === 'blocked';
      const relationship = operation === 'relationship-get' || operation === 'relationship-change';
      const contactUpdate = operation === 'alias' || operation === 'favorite' || operation === 'hidden' || operation === 'fingerprint';
      const resume = operation === 'resume';
      const conversation = operation === 'conversation' || resume;
      const search = operation === 'search';
      const removal = operation === 'remove' || operation === 'clear';
      const bookmarkList = operation === 'bookmarks';
      const notifications = operation === 'notification-get' || operation === 'notification-set';
      const readReceipts = operation === 'read-receipt-get' || operation === 'read-receipt-set';
      const options = { profileId, cursor: seek?.cursor ?? null, limit: directory ? directoryScanSize : pageSize };
      const readAt = directory ? now() : null;
      const readLease = current;
      const deliveryScope = deliverySlot;
      const historyDevice = operation === 'conversation-updates' || operation === 'read'
        ? await readHistoryDevice(profileId, epoch) : null;
      if (!allowed(epoch)) return revokedStatus(epoch);
      let page;
      let onlineLease;
      if (contactUpdate) {
        page = await updateFriend(current.store, profileId, request.peerId, epoch, async (tx, pairs, pair) => {
          if (operation === 'fingerprint') {
            if (request.fingerprint !== null && request.fingerprint !== request.peerId) return { status: 'mismatch' };
            await pairs.writeIdentityConfirmationFromTransaction(tx, profileId, request.peerId, request.fingerprint);
            return { status: 'updated', identityConfirmed: request.fingerprint !== null };
          }
          if (operation === 'favorite') {
            await pairs.writeFavoriteFromTransaction(tx, profileId, request.peerId, request.favorite);
            return { status: 'updated', favorite: request.favorite };
          }
          if (operation === 'hidden') {
            await pairs.writeHiddenFromTransaction(tx, profileId, request.peerId, pair.friendSinceMs, request.hidden);
            return { status: 'updated', hidden: request.hidden };
          }
          await pairs.writeAliasFromTransaction(tx, profileId, request.peerId, request.alias);
          return { status: 'updated', alias: request.alias };
        });
      } else if (notifications) {
        page = await notificationPreferences(current.store, profileId, request, epoch, operation === 'notification-set');
      } else if (readReceipts) {
        page = await readReceiptPreferences(current.store, profileId, request, epoch, operation === 'read-receipt-set');
      } else if (relationship) {
        page = operation === 'relationship-get'
          ? await readRelationship(current.store, profileId, request.peerId, epoch)
          : await changeRelationship(current.store, profileId, request, epoch);
        if (page.status === 'updated') {
          invalidateRelationship(request.peerId);
          if (request.action !== 'unblock') {
            current.peerClosureControl?.wake();
            current.consentRevocations?.wake();
            current.temporaryConsent?.wake();
          }
          messaging?.onLocalRelationshipClosed?.();
        }
      } else if (operation === 'request-resolve') {
        page = await resolveRequest(current, request, epoch);
      } else if (operation === 'request-cancel-local') {
        page = await cancelLocalRequest(current, request, epoch);
      } else if (operation === 'send') {
        page = await sendConversation(current.store, profileId, request, epoch);
      } else if (operation === 'delivery-status') {
        page = await readDeliveryStatuses(readLease, request, epoch);
      } else if (operation === 'conversation-updates') {
        page = await readConversationUpdates(current.store, profileId, request, epoch, historyDevice?.deviceId);
      } else if (removal || operation === 'bookmark') {
        page = await changeHistory(current.store, profileId, request, epoch, operation);
        if (page.status === 'removed' || page.status === 'cleared') {
          wakeMediaCleanup(current, epoch);
          for (const [token, item] of cursors) {
            if (item.operation === 'conversation' || item.operation === 'read' || item.operation === 'list') cursors.delete(token);
          }
          searchCursors.clear();
          readTokens.clear();
        }
        if (page.status === 'removed' || page.status === 'cleared' || page.status === 'updated') {
          invalidateBookmarks(request.peerId);
        }
      } else if (draft) {
        const checkDraftToken = () => {
          if (draftTokens.get(request.token) !== draft) {
            throw Object.assign(new Error('Friends draft token retired'), { code: 'FRIENDS_DRAFT_TOKEN_RETIRED' });
          }
        };
        page = await updateFriend(current.store, profileId, draft.peerId, epoch, async (tx, pairs, pair) => {
          checkDraftToken();
          if (pair.friendSinceMs !== draft.friendSinceMs) return { status: 'none' };
          await pairs.writeDraftFromTransaction(tx, profileId, draft.peerId, draft.friendSinceMs, request.text);
          if (request.text === '' && (typeof messaging?.stageAlternate === 'function' || typeof messaging?.stageStandby === 'function')) {
            await tx.removeState(alternateTextIntentNamespace, profileId + '.' + draft.peerId);
          }
          return { status: 'saved' };
        }, checkDraftToken);
        if (page.status === 'saved' && request.text === '' && allowed(epoch) &&
            (typeof messaging?.stageAlternate === 'function' || typeof messaging?.stageStandby === 'function')) {
          const key = profileId + '.' + draft.peerId;
          for (const [intentKey, intent] of sendIntents) {
            if ((intentKey === key || intentKey.startsWith(key + '.alternate.')) &&
                intent.queued && intent.friendSinceMs === draft.friendSinceMs) sendIntents.delete(intentKey);
          }
          if (sendSlot?.key === key && sendSlot.friendSinceMs === draft.friendSinceMs) {
            if (sendSlot.intent.queued) sendSlot.intent = newSendIntent(sendSlot.peerId, sendSlot.friendSinceMs, sendSlot.pairRevision);
            if (sendSlot.alternateSend?.intent.queued) sendSlot.alternateSend = undefined;
            if (sendSlot.standbySend?.intent.queued) sendSlot.standbySend = undefined;
          }
        }
      } else if (mark) {
        page = await updateFriend(current.store, profileId, mark.peerId, epoch, async (tx, pairs, pair) => {
          if (pair.friendSinceMs !== mark.friendSinceMs) return { status: 'none' };
          await tx.markIncomingRead({ profileId, peerId: mark.peerId, through: mark.through,
            readReceiptFriendSinceMs: pair.friendSinceMs });
          return { status: 'marked' };
        });
        if (page.status === 'marked' && acceptedConsentProvider()?.sendReadReceipts === true && allowed(epoch)) {
          current.acceptedConsent?.wake();
        }
      } else if (conversation) {
        if (!seek) {
          clearThumbnailAudience();
          clearLinkPreviewDraft();
          deliverySlot = undefined;
          attachmentSlot = undefined;
          clearRelayDiagnostics();
          if (!resume && attachmentAudience?.peerId !== request.peerId) clearAttachmentAudience();
        }
        if (interactiveHistoryLimits && typeof interactiveOutboxProvider()?.resolveActionTargets === 'function') {
          await current.interactiveOutbox?.ready;
          if (!allowed(epoch)) return revokedStatus(epoch);
        }
        page = await readConfirmedConversation(current.store, options, request, seek, epoch, resume);
        if (!seek && page.status) clearAttachmentAudience();
      } else if (bookmarkList) {
        page = await current.store.transaction(tx => tx.listIncomingBookmarks({ ...options, peerId: request.peerId }));
      } else if (search) {
        const store = current.store;
        page = await store.transaction(tx => scanHistory({
          localProfileId: profileId, peerId: request.peerId, query: request.query, filters: request.filters,
          cursor: options.cursor, mayRead: () => allowed(epoch),
          listPeers: (cursor, incomingOnly) => readLocalPeers(tx, profileId, cursor, incomingOnly),
          readHistory: (peerId, cursor, limit, incomingOnly) => readLocalHistory(tx, {
            profileId, peerId, cursor, limit, includeReceivedAt: true, mayRead: () => allowed(epoch),
          }, incomingOnly),
          readCaption: async (peerId, row) => {
            try {
              const { group } = await readHistoryAttachmentPresentation(tx, { profileId, peerId }, row);
              if (group?.index === 0) return group.caption;
            } catch (error) {
              if (!(error instanceof SyntaxError) && !['DM_FILE_QUEUE_UNAVAILABLE', 'DM_FILE_ENVELOPE_INVALID',
                'DM_INCOMING_FILE_INVALID', 'DM_INCOMING_FILE_GROUP_INVALID'].includes(error?.code)) throw error;
            }
          },
        }));
      } else if (directory) {
        const lease = current;
        const pairs = new FriendsPairStore({ storage: lease.store, localProfileId: profileId });
        const canReadOnline = typeof messaging?.profileExchange?.readPresence === 'function';
        page = request.onlineOnly && !canReadOnline ? { rows: [], nextCursor: null } : await pairs.listDirectory({
          ...options, kind: operation, nowMs: readAt, mayRead: () => allowed(epoch), hiddenOnly: request.hiddenOnly,
          query: request.query, includeRequestScope: operation === 'requests' && Boolean(messaging?.requestActions),
          projectPreview: operation === 'friends' ? projectDirectoryPreview : undefined,
        });
        if (page && operation === 'requests' && request.cursor === null) {
          const local = await listUnstagedFirstContactIntents({ storage: lease.store, localProfileId: profileId, nowMs: readAt });
          page = { ...page, local: local.filter(row => !request.query || row.peerProfileId.includes(request.query)) };
        }
        if (page && request.onlineOnly && canReadOnline && allowed(epoch)) {
          onlineLease = lease;
          page = { ...page, rows: await readOnlineContacts(lease, epoch, page.rows, readAt) };
        }
      } else if (operation === 'list') {
        if (!request.cursor) clearRelayDiagnostics();
        const store = current.store;
        page = await store.transaction?.(tx => readArchiveList(tx, options, epoch)) ??
          projectConversations(await store.listIncomingConversations(options));
      } else {
        const store = current.store;
        const input = { ...options, peerId: request.peerId };
        page = await store.transaction?.(async tx => {
          if (typeof tx.readConversationTimeline !== 'function') return null;
          const archived = await includeProtectedHistory(tx, { profileId, peerId: request.peerId, epoch,
            deviceId: historyDevice?.deviceId },
            await readLocalHistory(tx, { ...input, mayRead: () => allowed(epoch) }));
          archived.payload.outgoingHistory = true;
          return archived;
        }) ?? projectPage(await store.readIncomingHistory(input));
      }
      if (!allowed(epoch) || ((directory || search) && page === null)) return revokedStatus(epoch);
      const candidates = [...(page?.items ?? page?.payload?.items ?? []), ...(page?.changedItems ?? [])]
        .filter(item => item[draftRestoreCandidate] !== undefined);
      const localDeviceId = candidates.length ? await readDraftRestoreDevice(profileId) : undefined;
      const confirmed = await readIdentity();
      if (!allowed(epoch) || confirmed?.profileId !== profileId) return revokedStatus(epoch);
      if (candidates.length > 0) {
        const stillReading = () => allowed(epoch) && current === readLease && (conversation || deliverySlot === deliveryScope);
        if (!stillReading()) return revokedStatus(epoch);
        const binding = conversation ? { peerId: page.payload.peerId, friendSinceMs: page.friendSinceMs, pairRevision: page.pairRevision }
          : deliveryScope;
        const matchesDevice = candidates.some(candidate => candidate[draftRestoreCandidate] === localDeviceId);
        const samePair = binding && matchesDevice && await readLease.store.transaction(async tx => {
          if (!stillReading()) return false;
          const pairs = new FriendsPairStore({ storage: readLease.store, localProfileId: profileId });
          const pair = await readCurrentFriend(tx, pairs, profileId, binding.peerId);
          return pair !== null && pair.friendSinceMs === binding.friendSinceMs && pair.revision === binding.pairRevision;
        });
        if (!stillReading()) return revokedStatus(epoch);
        for (const candidate of candidates) {
          if (samePair && candidate[draftRestoreCandidate] === localDeviceId) candidate.canRestoreDraft = true;
          delete candidate[draftRestoreCandidate];
        }
      }
      if (operation === 'relationship-get' && page.status === 'ready') {
        for (const [token, binding] of relationshipTokens) {
          if (binding.peerId === request.peerId) relationshipTokens.delete(token);
        }
        const token = randomBytes(16).toString('hex');
        relationshipTokens.set(token, { profileId, peerId: request.peerId, epoch,
          relationship: page.relationship, pairRevision: page.pairRevision });
        if (relationshipTokens.size > maxRelationshipTokens) relationshipTokens.delete(relationshipTokens.keys().next().value);
        return { status: 'ready', relationship: page.relationship, token };
      }
      if ((contactUpdate || mark || draft || removal || operation === 'bookmark' || notifications || readReceipts || conversation || relationship ||
          operation === 'send' || operation === 'delivery-status' || operation === 'conversation-updates' ||
           operation === 'request-resolve' || operation === 'request-cancel-local') && page.status) {
        return page.status === 'locked' ? revokedStatus(epoch) : page;
      }
      const replyAt = directory ? now() : null;
      if (directory && (!Number.isSafeInteger(replyAt) || replyAt < readAt)) return { status: 'unavailable' };
      let projection = page;
      if (directory) {
        const rows = operation === 'requests' ? page.rows.filter(row => row.expiresAtMs > replyAt)
          .map(({ requestScope, ...row }) => {
            if (!requestScope) return row;
            for (const [token, binding] of requestTokens) {
              if (binding.peerId === row.peerId) requestTokens.delete(token);
            }
            const actionToken = randomBytes(16).toString('hex');
            requestTokens.set(actionToken, { ...requestScope, profileId, peerId: row.peerId, expiresAtMs: row.expiresAtMs });
            if (requestTokens.size > maxRequestTokens) requestTokens.delete(requestTokens.keys().next().value);
            return { ...row, actionToken };
          }) : onlineLease ? await projectOnlineContacts(onlineLease, epoch, page.rows, replyAt) : page.rows;
        if (operation === 'requests' && page.local) {
          for (const local of page.local) {
            if (local.expiresAtMs <= replyAt) continue;
            const cancelToken = randomBytes(16).toString('hex');
            localRequestTokens.set(cancelToken, { profileId, peerId: local.peerProfileId,
              localDeviceId: local.localDeviceId, requestId: local.requestId });
            if (localRequestTokens.size > maxRequestTokens) localRequestTokens.delete(localRequestTokens.keys().next().value);
            rows.push({ peerId: local.peerProfileId, direction: 'outgoing', expiresAtMs: local.expiresAtMs,
              pendingLocal: true, cancelToken });
          }
        }
        if (!allowed(epoch) || (onlineLease && current !== onlineLease)) return revokedStatus(epoch);
        projection = { payload: { rows }, cursor: page.nextCursor };
      } else if (bookmarkList) {
        projection = projectBookmarkPage(page);
      }
      const { payload, cursor } = projection;
      let nextCursor = null;
      if (cursor !== null) {
        nextCursor = randomBytes(16).toString('hex');
        scopedCursors.set(nextCursor, {
          cursor, profileId, peerId: conversation ? payload.peerId : request.peerId,
          operation: resume ? 'conversation' : operation, friendSinceMs: projection.friendSinceMs, unread: projection.unread,
          searchKey: request.searchKey,
          hiddenOnly: request.hiddenOnly, onlineOnly: request.onlineOnly, directoryQuery: request.query,
        });
        if (scopedCursors.size > maxCursors) scopedCursors.delete(scopedCursors.keys().next().value);
      }
      if (conversation && projection.markThrough !== null) {
        payload.readToken = issueReadToken(profileId, payload.peerId, projection.friendSinceMs, projection.markThrough);
        if (seek && deliverySlot?.profileId === profileId && deliverySlot.peerId === payload.peerId &&
            deliverySlot.friendSinceMs === projection.friendSinceMs && deliverySlot.pairRevision === projection.pairRevision &&
            deliverySlot.initialInboxHead === projection.markThrough) deliverySlot.initialCovered = true;
      }
      if (conversation && !seek) {
        const temporaryTextOnly = payload.temporaryTextOnly === true;
        for (const [token, binding] of draftTokens) {
          if (binding.profileId === profileId && binding.peerId === payload.peerId) {
            draftTokens.delete(token);
            break;
          }
        }
        const token = randomBytes(16).toString('hex');
        draftTokens.set(token, { profileId, peerId: payload.peerId, friendSinceMs: projection.friendSinceMs });
        if (draftTokens.size > maxDraftTokens) draftTokens.delete(draftTokens.keys().next().value);
        linkPreviewDraftToken = token;
        payload.draftToken = token;
        relayDiagnosticsSlot = { token, profileId, peerId: payload.peerId,
          friendSinceMs: projection.friendSinceMs, pairRevision: projection.pairRevision };
        const sendToken = issueSendToken(profileId, payload.peerId, projection.friendSinceMs, projection.pairRevision, false, temporaryTextOnly);
        if (sendToken !== undefined) {
          payload.sendToken = sendToken;
          if (!temporaryTextOnly && projection.canReply) payload.canReply = true;
        }
        if (temporaryTextOnly) clearAttachmentAudience();
        const attachmentToken = temporaryTextOnly ? undefined :
          issueAttachmentToken(profileId, payload.peerId, projection.friendSinceMs, projection.pairRevision);
        if (typeof attachmentFiles?.thumbnail === 'function') {
          thumbnailAudience = { profileId, peerId: payload.peerId, friendSinceMs: projection.friendSinceMs, pairRevision: projection.pairRevision };
        }
        if (attachmentToken !== undefined) {
          payload.attachmentToken = attachmentToken;
          if (galleryQueueEnabled()) payload.canSendGallery = true;
        }
        if (payload.outgoingHistory) {
          const deliveryToken = randomBytes(16).toString('hex');
          deliverySlot = { token: deliveryToken, profileId, peerId: payload.peerId,
            friendSinceMs: projection.friendSinceMs, pairRevision: projection.pairRevision, temporaryTextOnly };
          payload.deliveryToken = deliveryToken;
          if (!temporaryTextOnly && typeof messaging?.stageTextMutation === 'function') payload.canMutateText = true;
          if (typeof messaging?.stageSharedPin === 'function') {
            if (temporaryTextOnly) payload.canReadSharedPins = true;
            else payload.canSharePins = true;
          }
          if (!temporaryTextOnly && interactiveHistoryLimits && typeof interactiveOutboxProvider()?.resolveActionTargets === 'function') {
            const outbox = current.interactiveOutbox?.outbox;
            if (typeof outbox?.stageAction === 'function') payload.canInteract = true;
            if (typeof outbox?.stageCreate === 'function') payload.canCreateInteractive = true;
          }
          if (projection.updateHead) {
            const { head, inboxHead } = projection.updateHead;
            deliverySlot.initialInboxHead = inboxHead;
            deliverySlot.initialCovered = projection.unread === null || projection.markThrough !== null;
            deliverySlot.cursors = new Map();
            payload.updateCursor = updateCursorFor(deliverySlot, head, inboxHead,
              projection.updateHead.interactiveHead, projection.updateHead.receiptHead, projection.updateHead.mutationHead);
          }
        }
      }
      return { status: 'ready', ...payload, nextCursor };
    } catch (error) {
      if (epoch !== revision || !foreground() ||
          error?.code === 'FRIENDS_UPDATE_REVOKED' || error?.code === 'DM_HISTORY_CLEAR_REVOKED') return revokedStatus(epoch);
      if (error?.code === 'FRIENDS_DRAFT_TOKEN_RETIRED') return { status: 'invalid-request' };
      if (operation === 'badge-store') return { status: 'unavailable' };
      if (operation === 'signal-setup-store') {
        return { status: error?.code === 'DM_STORAGE_UNINITIALIZED' ? 'storage-uninitialized' : 'unavailable' };
      }
      if (error?.code === 'DM_FRIENDS_DIRECTORY_UNAVAILABLE' || error?.code === 'DM_HISTORY_REMOVE_UNAVAILABLE' ||
          error?.code === 'DM_BOOKMARKS_UNAVAILABLE') {
        return { status: 'unavailable' };
      }
      void revoke();
      return { status: error?.code === 'DM_STORAGE_UNINITIALIZED' ? 'storage-uninitialized' : 'unavailable' };
    }
  }

  function read(input, operation, addressedDocumentCurrent, standby = false) {
    let request;
    if (operation === 'initialize' || operation === 'resume') request = { peerId: null, cursor: null };
    else if (operation === 'badge-store') request = { cursor: null, canRead: input };
    else if (operation === 'alias' || operation === 'favorite' || operation === 'hidden' || operation === 'fingerprint') {
      request = readContactUpdate(input, operation);
    }
    else if (operation === 'draft') request = readDraftRequest(input);
    else if (operation === 'delivery-status') request = readDeliveryStatusRequest(input);
    else if (operation === 'conversation-updates') request = readConversationUpdateRequest(input);
    else if (operation === 'request-resolve') request = readRequestAction(input);
    else if (operation === 'request-cancel-local') request = readLocalRequestCancellation(input);
    else if (operation === 'send') {
      request = addressedDocumentCurrent ? readDraftRequest(input) : readSendRequest(input);
      if (!request?.text.trim()) return Promise.resolve({ status: 'invalid-request' });
      if (addressedDocumentCurrent) request.addressedDocumentCurrent = addressedDocumentCurrent;
      if (standby) request.standby = true;
    }
    else if (operation === 'search') request = readSearchRequest(input);
    else if (operation === 'remove') request = readRemoveRequest(input);
    else if (operation === 'clear') request = readClearRequest(input);
    else if (operation === 'relationship-get' || operation === 'relationship-change') {
      request = readRelationshipRequest(input, operation === 'relationship-change');
    }
    else if (operation === 'bookmarks' || operation === 'bookmark') request = readBookmarkRequest(input, operation === 'bookmarks');
    else if (operation === 'notification-get' || operation === 'notification-set') {
      const preferences = readNotificationRequest(input, operation === 'notification-set');
      if (preferences) request = { ...preferences, cursor: null };
    }
    else if (operation === 'read-receipt-get' || operation === 'read-receipt-set') {
      const setting = operation === 'read-receipt-set';
      const fields = setting ? ['peerId', 'mode'] : ['peerId'];
      if (input && typeof input === 'object' && Reflect.ownKeys(input).length === fields.length &&
          fields.every(field => Object.hasOwn(input, field))) {
        const { peerId, mode } = input;
        const validPeer = peerId === null || (typeof peerId === 'string' && peerId.length === 64 && profilePattern.test(peerId));
        if (validPeer && (!setting || mode === 'on' || mode === 'off' || (peerId !== null && mode === 'inherit'))) {
          request = { peerId, mode, cursor: null };
        }
      }
    }
    else if (operation === 'mark' && typeof input === 'string' && cursorPattern.test(input)) {
      request = { token: input, cursor: null };
    } else if (operation !== 'mark') request = readRequest(input, operation);
    if (!request) return Promise.resolve({ status: 'invalid-request' });
    if (ended || failed) return Promise.resolve({ status: 'unavailable' });
    const epoch = revision;
    if (operation === 'draft') return queueDraft(request, epoch);
    if (operation === 'delivery-status' || operation === 'conversation-updates') return startRead(request, epoch, operation);
    if (waitsForActive(operation)) return waitForRead(request, epoch, operation);
    return startRead(request, epoch, operation);
  }

  async function resumeOutbox() {
    const firstContact = messaging?.firstContactRequests;
    if (!messaging?.outbox && !messaging?.requestActions && !messaging?.inbox &&
        typeof firstContact?.openWorker !== 'function' && typeof firstContact?.openReceiver !== 'function' &&
        !attachmentWorkerEnabled() && !interactiveOutboxProvider() &&
        !acceptedConsentProvider() && !alternateConsentWorkerEnabled() && (!current || !mediaCleanupEnabled(current))) return;
    const epoch = revision;
    while (active && allowed(epoch)) await active.task;
    if (allowed(epoch)) await startRead({ peerId: null, cursor: null }, epoch, 'outbox-resume');
  }

  async function withRelayAccess(readDevice, work, allowDelivery) {
    const epoch = revision;
    if (!allowed(epoch)) return null;
    const lease = await acquireAttachmentStore(epoch);
    return runRequestJob(lease, epoch, async ({ store, profileId, requireCurrent, signal }) => {
      const device = await readDevice(profileId);
      if (!requireCurrent() || device?.profileId !== profileId || typeof device.deviceId !== 'string' ||
          !profilePattern.test(device.deviceId)) return null;
      return work({ storage: store, profileId, localDeviceId: device.deviceId, requireCurrent, signal });
    }, allowDelivery);
  }

  const withRelaySelectionAccess = (readDevice, work) => withRelayAccess(readDevice, work, false);
  const withOwnDeviceRelayAccess = (readDevice, work) => withRelayAccess(readDevice, work, true);

  async function alternateDeviceAction(request, documentCurrent, submit = false) {
    const slot = sendSlot;
    const lease = current;
    const epoch = revision;
    const provider = messaging?.alternateDevices;
    if (!provider || !slot || slot.temporaryTextOnly || !lease || lease.profileId !== slot.profileId ||
        request.peerId !== slot.peerId) return { status: 'unavailable' };
    const selected = submit ? alternateDeviceTokens.get(request.token) : null;
    if (submit ? selected?.slot !== slot : request.token !== slot.token) return { status: 'unavailable' };
    const live = () => current === lease && sendSlot === slot && allowed(epoch) && documentCurrent() &&
      (!selected || (alternateDeviceTokens.get(request.token) === selected && selected.documentCurrent() && now() < selected.expiresAtMs));
    if (!live()) return { status: 'locked' };
    try {
      return await runOutsideWriter(() => runRequestJob(lease, epoch, async ({ store, profileId, signal, requireCurrent }) => {
        const input = { storage: store, profileId, peerId: slot.peerId, friendSinceMs: slot.friendSinceMs,
          pairRevision: slot.pairRevision, anchorDigest: slot.alternateAnchorDigest, signal, requireCurrent: () => requireCurrent() && live() };
        if (selected) {
          const sent = await provider.request(input, selected);
          if (!input.requireCurrent()) return { status: 'locked' };
          if (sent) {
            alternateDeviceTokens.delete(request.token);
            lease.alternateConsentWorker?.wake();
          }
          return { status: sent ? 'requested' : 'unavailable' };
        }
        const result = await provider.list(input);
        if (!input.requireCurrent()) return { status: 'locked' };
        if (!result || result.expiresAtMs <= now() || !Array.isArray(result.deviceIds) || result.deviceIds.length === 0 ||
          result.deviceIds.length > 10 || !result.deviceIds.every(id => typeof id === 'string' && profilePattern.test(id))) return { status: 'unavailable' };
        alternateDeviceTokens.clear();
        const devices = result.deviceIds.map(deviceId => {
          const token = randomBytes(16).toString('hex');
          alternateDeviceTokens.set(token, { slot, documentCurrent, anchorDigest: result.anchorDigest, deviceId,
            authority: result.authority, expiresAtMs: result.expiresAtMs });
          return { token, label: '••• ' + deviceId.slice(0, 8).toUpperCase() };
        });
        return { status: 'ready', devices };
      }));
    } catch {
      return { status: live() ? 'unavailable' : 'locked' };
    }
  }

  async function listAddressedSendTarget(request, documentCurrent, standby = false) {
    const slot = sendSlot;
    const lease = current;
    const epoch = revision;
    const provider = standby ? messaging?.standbyText : messaging?.alternateDevices;
    const stage = standby ? messaging?.stageStandby : messaging?.stageAlternate;
    const choiceKey = standby ? 'standbySend' : 'alternateSend';
    if (typeof provider?.listSendTarget !== 'function' || typeof stage !== 'function' ||
        !slot || slot.temporaryTextOnly || !lease || lease.profileId !== slot.profileId || request.peerId !== slot.peerId ||
        request.token !== slot.token) return { status: 'unavailable' };
    const live = () => current === lease && sendSlot === slot && allowed(epoch) && documentCurrent();
    if (!live()) return { status: 'locked' };
    try {
      return await runOutsideWriter(() => runRequestJob(lease, epoch, async ({ store, profileId, signal, requireCurrent }) => {
        const usable = () => requireCurrent() && live();
        if (!usable()) return { status: 'locked' };
        const target = await provider.listSendTarget({ storage: store, profileId, peerId: slot.peerId, friendSinceMs: slot.friendSinceMs,
          pairRevision: slot.pairRevision, signal, requireCurrent: usable });
        if (!usable()) return { status: 'locked' };
        if (typeof target?.digest !== 'string' || typeof target.deviceId !== 'string' ||
            !profilePattern.test(target.digest) || !profilePattern.test(target.deviceId) ||
            !Number.isSafeInteger(target.expiresAtMs) || now() >= target.expiresAtMs) return { status: 'unavailable' };
        const route = standby ? readProposedRelayRoute(target.route) : null;
        if (standby && (!route || typeof target.localDeviceId !== 'string' || !profilePattern.test(target.localDeviceId))) {
          return { status: 'unavailable' };
        }
        const digest = standby ? createHash('sha256').update('pawtalk:friends:standby-text:').update(target.digest).digest('hex') : target.digest;
        const label = route ? new URL(route.origin).host : '••• ' + target.deviceId.slice(0, 8).toUpperCase();
        const previous = slot[choiceKey];
        if (previous?.documentCurrent() && previous.target.digest === digest && previous.target.deviceId === target.deviceId &&
            previous.target.expiresAtMs === target.expiresAtMs && (!route || (sameProposalRoute(previous.target.route, route) &&
              previous.target.localDeviceId === target.localDeviceId))) {
          return { status: 'ready', token: previous.token, label };
        }
        if (sending) return { status: 'unavailable' };
        const token = randomBytes(16).toString('hex');
        const key = slot.key + '.alternate.' + digest;
        const saved = sendIntents.get(key);
        const intent = saved?.friendSinceMs === slot.friendSinceMs && saved.pairRevision === slot.pairRevision
          ? saved : newSendIntent(slot.peerId, slot.friendSinceMs, slot.pairRevision);
        slot[choiceKey] = { token, documentCurrent, target: Object.freeze({
          digest, deviceId: target.deviceId, expiresAtMs: target.expiresAtMs,
          ...(route && { route, localDeviceId: target.localDeviceId, authorizationDigest: target.digest }),
        }), key, intent };
        return { status: 'ready', token, label };
      }));
    } catch {
      return { status: live() ? 'unavailable' : 'locked' };
    }
  }

  async function relayDiagnostics(request, documentCurrent) {
    const slot = relayDiagnosticsSlot;
    const lease = current;
    const epoch = revision;
    if (typeof readRelayDiagnostics !== 'function' || !slot || !lease || lease.profileId !== slot.profileId ||
        request.peerId !== slot.peerId || request.token !== slot.token || slot.busy) return { status: 'unavailable' };
    const live = () => relayDiagnosticsSlot === slot && current === lease && allowed(epoch) && documentCurrent();
    if (!live()) return { status: 'locked' };
    slot.busy = true;
    const controller = new AbortController();
    slot.controller = controller;
    try {
      return await runOutsideWriter(() => runRequestJob(lease, epoch, async ({ store, profileId, requireCurrent, signal }) => {
        const usable = () => requireCurrent() && live();
        if (!usable()) return { status: 'locked' };
        const { peerId, friendSinceMs, pairRevision } = slot;
        const key = profileId + '.' + peerId;
        const result = await readRelayDiagnostics({ storage: store, profileId, peerId, friendSinceMs, pairRevision,
          signal: AbortSignal.any([signal, controller.signal]), requireCurrent: usable,
          async readAmbiguousIntent(tx) {
            if (!usable()) return true;
            const volatile = sendIntents.get(key);
            if (sending || (volatile?.friendSinceMs === friendSinceMs && volatile.pairRevision === pairRevision &&
                volatile.contentDigest !== undefined && !volatile.queued)) return true;
            const durable = await readAlternateTextIntent(tx, { key, peerId, friendSinceMs, pairRevision });
            return !!durable;
          } });
        if (!usable()) return { status: 'locked' };
        if (!result) return { status: 'unavailable' };
        const { currentRoute, backupRoute, availability, roundTripMs, pendingTexts, preparedPackets, issue,
          newTextReadiness } = result;
        return { status: 'ready', currentRoute, backupRoute, availability, roundTripMs, pendingTexts, preparedPackets,
          ...(newTextReadiness && { newTextReadiness }),
          ...(issue && { issue }) };
      }));
    } catch {
      return { status: live() ? 'unavailable' : 'locked' };
    } finally {
      controller.abort();
      slot.controller = undefined;
      slot.busy = false;
    }
  }

  async function probeRelaySelection({ peerId, route }, documentCurrent) {
    const epoch = revision;
    if (typeof readRelayDiagnostics !== 'function' || relaySelectionProbe === epoch) return { status: 'unavailable' };
    const live = () => allowed(epoch) && documentCurrent();
    if (!live()) return { status: 'locked' };
    relaySelectionProbe = epoch;
    try {
      const lease = await acquireAttachmentStore(epoch);
      return await runOutsideWriter(() => runRequestJob(lease, epoch, async ({ store, profileId, requireCurrent, signal }) => {
        const usable = () => requireCurrent() && live();
        if (!usable()) return { status: 'locked' };
        const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
        const pair = await store.transaction(tx => readCurrentFriend(tx, pairs, profileId, peerId));
        if (!usable()) return { status: 'locked' };
        if (!pair) return { status: 'unavailable' };
        const result = await readRelayDiagnostics({ storage: store, profileId, peerId,
          friendSinceMs: pair.friendSinceMs, pairRevision: pair.revision, expectedRoute: route, signal, requireCurrent: usable });
        if (!usable()) return { status: 'locked' };
        if (!result || !['reachable', 'unavailable', 'unverified'].includes(result.availability)) return { status: 'unavailable' };
        const issue = ['consent-missing', 'route-inactive', 'relay-denied', 'relay-unavailable'].includes(result.issue)
          ? result.issue : undefined;
        const roundTripMs = Number.isSafeInteger(result.roundTripMs) && result.roundTripMs >= 0
          ? result.roundTripMs : null;
        return { status: 'ready', availability: result.availability, roundTripMs, ...(issue && { issue }) };
      }));
    } catch {
      return { status: live() ? 'unavailable' : 'locked' };
    } finally {
      if (relaySelectionProbe === epoch) relaySelectionProbe = undefined;
    }
  }

  function relayCandidateToken(binding) {
    const token = randomBytes(16).toString('hex');
    relayCandidateTokens.set(token, binding);
    if (relayCandidateTokens.size > maxRelayCandidateTokens) relayCandidateTokens.delete(relayCandidateTokens.keys().next().value);
    return token;
  }

  async function relayCandidateAction({ peerId, token }, documentCurrent, check) {
    const port = messaging?.relayCandidates;
    if (typeof port?.list !== 'function' || typeof port.check !== 'function' || relayCandidateOperation) {
      return { status: 'unavailable' };
    }
    const epoch = revision;
    if (!allowed(epoch) || !documentCurrent()) return { status: 'locked' };
    const binding = check ? relayCandidateTokens.get(token) : undefined;
    if (check && (binding?.purpose !== 'check' || binding.peerId !== peerId || binding.epoch !== epoch || !binding.documentCurrent() ||
        binding.expected.expiresAtMs <= now())) return { status: 'unavailable' };
    if (check) relayCandidateTokens.delete(token);
    else clearRelayCandidates(peerId);
    const operation = { peerId, controller: new AbortController() };
    relayCandidateOperation = operation;
    const live = () => relayCandidateOperation === operation && allowed(epoch) && documentCurrent() &&
      (!binding || binding.documentCurrent());
    try {
      const lease = await acquireAttachmentStore(epoch, binding?.profileId, 'relay-candidate-store');
      return await runOutsideWriter(() => runRequestJob(lease, epoch, async ({ store, profileId, requireCurrent, signal }) => {
        const usable = () => requireCurrent() && live();
        if (!usable()) return { status: 'locked' };
        const scoped = { storage: store, profileId, peerId, requireCurrent: usable,
          signal: AbortSignal.any([signal, operation.controller.signal]) };
        if (check) {
          const result = await port.check({ ...scoped, deviceId: binding.deviceId, peerDeviceId: binding.peerDeviceId,
            expected: binding.expected });
          if (!usable() || (await readIdentity())?.profileId !== profileId || !usable()) return { status: 'locked' };
          const candidate = projectRelayCandidate(result, now(), true);
          if (!candidate) return { status: 'unavailable' };
          if (candidate.canConfirm === true) {
            candidate.confirmationToken = relayCandidateToken({ ...binding, purpose: 'confirm',
              expected: { ...candidate, proof: binding.expected.proof } });
          }
          return { status: 'ready', candidate };
        }
        const results = await port.list(scoped);
        if (!usable() || (await readIdentity())?.profileId !== profileId || !usable()) return { status: 'locked' };
        const items = [];
        const at = now();
        for (const { candidate, proof, deviceId, peerDeviceId } of results) {
          const expected = projectRelayCandidate(candidate, at, true);
          if (!expected) continue;
          const purpose = expected.canConfirm === true ? 'confirm' : expected.status === 'pending-compatibility' ? 'check' : null;
          const token = purpose && typeof proof === 'string'
            ? relayCandidateToken({ purpose, peerId, deviceId, peerDeviceId, profileId, epoch, documentCurrent,
              expected: { ...expected, proof } })
            : randomBytes(16).toString('hex');
          items.push({ ...expected, token });
        }
        const offers = [];
        if (typeof messaging?.routeProposals?.listOffers === 'function') {
          const available = await messaging.routeProposals.listOffers(scoped);
          if (!usable() || (await readIdentity())?.profileId !== profileId || !usable()) return { status: 'locked' };
          for (const offer of available.slice(0, 16)) {
            const route = readProposedRelayRoute(offer.route);
            if (!route || typeof offer.peerDeviceId !== 'string' || !profilePattern.test(offer.peerDeviceId) ||
                !Number.isSafeInteger(offer.expiresAtMs) || at >= offer.expiresAtMs) continue;
            const token = relayCandidateToken({ purpose: 'offer', profileId, peerId, documentCurrent, epoch, expected: offer });
            offers.push({ token, label: new URL(route.origin).host, device: offer.peerDeviceId.slice(0, 8).toUpperCase() });
          }
        }
        return { status: 'ready', items, ...(offers.length && { offers }) };
      }));
    } catch {
      return { status: live() ? 'unavailable' : 'locked' };
    } finally {
      operation.controller.abort();
      if (relayCandidateOperation === operation) relayCandidateOperation = undefined;
    }
  }

  async function offerRelayCandidate({ peerId, token }, documentCurrent) {
    const port = messaging?.routeProposals;
    const binding = relayCandidateTokens.get(token);
    const epoch = revision;
    if (relayCandidateOperation || typeof port?.sendOffer !== 'function' || binding?.purpose !== 'offer' ||
        binding.peerId !== peerId || binding.epoch !== epoch || now() >= binding.expected.expiresAtMs) return { status: 'unavailable' };
    if (!allowed(epoch) || !documentCurrent() || !binding.documentCurrent()) return { status: 'locked' };
    relayCandidateTokens.delete(token);
    const operation = { peerId, controller: new AbortController() };
    relayCandidateOperation = operation;
    const live = () => relayCandidateOperation === operation && allowed(epoch) && documentCurrent() && binding.documentCurrent();
    try {
      const lease = await acquireAttachmentStore(epoch, binding.profileId, 'relay-candidate-store');
      return await runOutsideWriter(() => runRequestJob(lease, epoch, async ({ store, profileId, requireCurrent, signal }) => {
        const usable = () => requireCurrent() && live();
        if (!usable() || profileId !== binding.profileId) return { status: 'locked' };
        const result = await port.sendOffer({ storage: store, profileId, peerId, requireCurrent: usable,
          signal: AbortSignal.any([signal, operation.controller.signal]) }, binding.expected);
        if (!usable() || (await readIdentity())?.profileId !== profileId || !usable()) return { status: 'locked' };
        return { status: result?.status === 'submitted' ? 'submitted' : result?.status === 'queued' ? 'queued' : 'unavailable' };
      }));
    } catch {
      return { status: live() ? 'unavailable' : 'locked' };
    } finally {
      operation.controller.abort();
      if (relayCandidateOperation === operation) relayCandidateOperation = undefined;
    }
  }

  async function confirmRelayCandidate({ peerId, token }, documentCurrent, confirm) {
    const port = messaging?.relayCandidates;
    if (relayCandidateConfirmation || typeof port?.prepareApproval !== 'function' || typeof port.approve !== 'function' ||
        typeof messaging?.outbox?.getDeviceId !== 'function' || typeof confirm !== 'function') return { status: 'unavailable' };
    const binding = relayCandidateTokens.get(token);
    const liveDocument = () => documentCurrent() && binding.documentCurrent();
    if (binding?.purpose !== 'confirm' || binding.peerId !== peerId || binding.epoch !== revision ||
        !liveDocument() || binding.expected.expiresAtMs <= now()) return { status: 'unavailable' };
    relayCandidateTokens.delete(token);
    relayCandidateConfirmation = true;
    const { expected, peerDeviceId } = binding;
    const withAccess = work => withRelaySelectionAccess(async profileId => {
      const deviceId = await messaging.outbox.getDeviceId({ profileId });
      return { profileId, deviceId };
    }, ({ storage, profileId, localDeviceId: deviceId, signal, requireCurrent }) => {
      const current = () => liveDocument() && requireCurrent() && expected.expiresAtMs > now();
      return current() && profileId === binding.profileId && deviceId === binding.deviceId
        ? work({ peerId, route: expected.route, revision: expected.revision,
          storage, profileId, deviceId, peerDeviceId, signal, expected, requireCurrent: current })
        : null;
    });
    try {
      const prepared = await withAccess(async scope => {
        const current = await port.prepareApproval(scope);
        return current?.proof === expected.proof && current?.peerDeviceId === peerDeviceId &&
          current.revision === expected.revision && sameProposalRoute(current.route, expected.route) && scope.requireCurrent();
      });
      if (!documentCurrent()) return { status: 'locked' };
      if (!prepared) return { status: 'unavailable' };
      if (!await confirm({ peerId, route: expected.route })) return { status: 'cancelled' };
      if (!documentCurrent()) return { status: 'locked' };
      const authorized = await withAccess(port.approve);
      if (!documentCurrent()) return { status: 'locked' };
      const candidate = projectRelayCandidate(authorized, now(), true);
      return candidate ? { status: 'ready', candidate } : { status: 'unavailable' };
    } catch {
      return { status: documentCurrent() ? 'unavailable' : 'locked' };
    } finally { relayCandidateConfirmation = false; }
  }

  async function readCurrentContactPresence(exchange, input) {
    const observation = await exchange.readPresence?.(input);
    if (!input.requireCurrent() || !observation || !Number.isSafeInteger(observation.expiresAtMs)) return null;
    const at = now();
    if (!Number.isSafeInteger(at) || at <= 0) return null;
    if (at >= observation.expiresAtMs) {
      // Retire the exact pulse observed across the protected read, including
      // when the clock crosses its expiry before the renderer receives it.
      await exchange.readPresence({ ...input, expired: { observation, at } });
      return null;
    }
    return ['available', 'away', 'dnd'].includes(observation.mode) ? { observation, at } : null;
  }

  function readOnlineContacts(lease, epoch, rows, readAt) {
    const exchange = messaging?.profileExchange;
    if (typeof exchange?.readPresence !== 'function') return [];
    return runRequestJob(lease, epoch, async ({ store, profileId, signal, requireCurrent }) => {
      const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
      const online = [];
      for (const row of rows) {
        if (!requireCurrent()) break;
        const { pair } = await pairs.readPair(profileId, row.peerId) ?? {};
        if (!requireCurrent() || currentRelationship(pair, readAt) !== 'friends') continue;
        const scope = { peerId: row.peerId, pairRevision: pair.revision, friendSinceMs: pair.friendSinceMs };
        const presence = await readCurrentContactPresence(exchange,
          { ...scope, storage: store, profileId, requireCurrent, signal }).catch(() => null);
        if (presence && requireCurrent()) online.push({ row, scope, observation: presence.observation });
      }
      return online;
    });
  }

  async function projectOnlineContacts(lease, epoch, entries, at) {
    let remaining = entries;
    let cutoff = at;
    while (true) {
      const expired = remaining.filter(({ observation }) => observation.expiresAtMs <= cutoff);
      if (!expired.length) return remaining.map(({ row, observation }) => ({ ...row, onlineUntilMs: observation.expiresAtMs }));
      // Another protected read can cross a pulse's deadline. Retire only the
      // exact observation, under the same profile, pair and route authority.
      remaining = remaining.filter(({ observation }) => observation.expiresAtMs > cutoff);
      await runRequestJob(lease, epoch, async ({ store, profileId, signal, requireCurrent }) => {
        for (const { scope, observation } of expired) {
          if (!requireCurrent()) break;
          await messaging.profileExchange.readPresence({ ...scope, storage: store, profileId, signal, requireCurrent,
            expired: { observation, at: cutoff } }).catch(() => null);
        }
      });
      if (!allowed(epoch)) return [];
      const checkedAt = now();
      if (!Number.isSafeInteger(checkedAt) || checkedAt < cutoff) return [];
      cutoff = checkedAt;
    }
  }

  async function peerProfileAction({ peerId }, documentCurrent, action = 'read') {
    const exchange = messaging?.profileExchange;
    const slot = sendSlot;
    const lease = current;
    const epoch = revision;
    if (!exchange || !slot || !lease || slot.profileId !== lease.profileId || slot.peerId !== peerId ||
        (action === 'share' && (slot.temporaryTextOnly || typeof readOwnProfileDetails !== 'function'))) return { status: 'unavailable' };
    const live = () => current === lease && sendSlot === slot && allowed(epoch) && documentCurrent();
    if (!live()) return { status: 'locked' };
    try {
      return await runOutsideWriter(() => runRequestJob(lease, epoch, async ({ store, profileId, requireCurrent, signal }) => {
        const usable = () => requireCurrent() && live();
        if (!usable()) return { status: 'locked' };
        const input = { storage: store, profileId, peerId, pairRevision: slot.pairRevision,
          friendSinceMs: slot.friendSinceMs, signal, requireCurrent: usable };
        if (action === 'read') {
          const details = await exchange.read(input);
          if (!usable()) return { status: 'locked' };
          const currentPresence = await readCurrentContactPresence(exchange, input);
          if (!usable()) return { status: 'locked' };
          const { observation, at } = currentPresence ?? {};
          const presence = observation && { mode: observation.mode, expiresAtMs: observation.expiresAtMs,
            ...(Number.isSafeInteger(observation.lastActivityAtMs) && observation.lastActivityAtMs > 0 &&
              observation.lastActivityAtMs <= at && { lastActivityAtMs: observation.lastActivityAtMs }) };
          return details || presence ? { status: 'ready', ...(details && { details }), ...(presence && { presence }) }
            : { status: 'unavailable' };
        }
        const prior = await exchange.readProgress(input);
        if (!usable()) return { status: 'locked' };
        if (prior?.status !== 'ready') return { status: 'unavailable' };
        if (action === 'progress') return { status: prior.delivery === 'relay-accepted' ? 'submitted'
          : prior.delivery === 'queued' ? 'queued' : 'unavailable' };
        const details = await readOwnProfileDetails(profileId);
        if (!usable()) return { status: 'locked' };
        if (!details) return { status: 'unavailable' };
        const { nickname, bio, customStatus, avatar } = details;
        const staged = await exchange.stage({ ...input, operationId: randomBytes(16).toString('hex'),
          expectedRevision: prior.revision, details: { nickname, bio, customStatus, avatar } });
        if (staged?.status === 'staged' || staged?.status === 'already-staged') {
          lease.acceptedConsent?.wake();
          return usable() ? { status: staged.delivery === 'relay-accepted' ? 'submitted' : 'queued' } : { status: 'locked' };
        }
        return { status: usable() ? 'unavailable' : 'locked' };
      }, action === 'share'));
    } catch {
      return { status: live() ? 'unavailable' : 'locked' };
    }
  }

  async function alternateInvitationAction(request, documentCurrent, accept = false) {
    const slot = sendSlot;
    const lease = current;
    const epoch = revision;
    if (typeof messaging?.openAlternateConsentReceiver !== 'function' || !slot || slot.temporaryTextOnly || !lease ||
        lease.profileId !== slot.profileId || request.peerId !== slot.peerId) return { status: 'unavailable' };
    const selected = accept ? slot.alternateInvitations?.tokens.get(request.token) : null;
    if (accept ? !selected : request.token !== slot.token) return { status: 'unavailable' };
    const live = () => sendSlot === slot && current === lease && allowed(epoch) && documentCurrent() &&
      (!selected || (selected.documentCurrent() && now() < selected.expiresAtMs));
    if (!live()) return { status: 'locked' };
    const state = slot.alternateInvitations ??= { receiver: messaging.openAlternateConsentReceiver(), tokens: new Map() };
    if (state.busy) return { status: 'unavailable' };
    state.busy = true;
    try {
      return await runOutsideWriter(() => runRequestJob(lease, epoch, async ({ store, profileId, signal, requireCurrent }) => {
        const input = { storage: store, profileId, peerId: slot.peerId, friendSinceMs: slot.friendSinceMs,
          expectedPairRevision: slot.pairRevision, signal, requireCurrent: () => requireCurrent() && live() };
        if (!input.requireCurrent()) return { status: 'locked' };
        if (selected) {
          const result = await state.receiver.accept({ ...input, token: selected.token });
          if (!input.requireCurrent()) return { status: 'locked' };
          if (result?.status !== 'ready') return { status: 'unavailable' };
          state.tokens.delete(request.token);
          lease.alternateConsentWorker?.wake();
          return { status: 'accepted' };
        }
        const result = await state.receiver.list(input);
        if (!input.requireCurrent()) return { status: 'locked' };
        if (result?.status !== 'ready' || !Array.isArray(result.items) || result.items.length > 32) return { status: 'unavailable' };
        state.tokens.clear();
        const items = [];
        for (const invitation of result.items) {
          if (!invitation?.token || typeof invitation.peerDeviceId !== 'string' || !profilePattern.test(invitation.peerDeviceId) ||
              !Number.isSafeInteger(invitation.expiresAtMs) ||
              now() >= invitation.expiresAtMs) continue;
          const token = randomBytes(16).toString('hex');
          state.tokens.set(token, { documentCurrent, token: invitation.token, expiresAtMs: invitation.expiresAtMs });
          items.push({ token, label: '••• ' + invitation.peerDeviceId.slice(0, 8).toUpperCase(),
            ...(invitation.authorized === true && { authorized: true }) });
        }
        return { status: 'ready', items };
      }));
    } catch {
      return { status: live() ? 'unavailable' : 'locked' };
    } finally {
      state.busy = false;
    }
  }

  async function inspectSignalSetup(profileId, inspect) {
    const epoch = revision;
    while (active && allowed(epoch)) await active.task;
    if (!allowed(epoch)) return revokedStatus(epoch);
    const result = await startRead({ cursor: null, expectedProfileId: profileId }, epoch, 'signal-setup-store');
    if (result.status !== 'signal-setup-store') return result;
    return await runRequestJob(result.lease, epoch, async ({ store, requireCurrent }) => {
      if (!requireCurrent()) return { status: 'locked' };
      return inspect(store, requireCurrent);
    }) ?? revokedStatus(epoch);
  }

  function queueDraft(request, epoch) {
    if (!allowed(epoch)) return Promise.resolve(revokedStatus(epoch));
    if (draftTokens.get(request.token)?.peerId !== request.peerId) {
      return Promise.resolve({ status: 'invalid-request' });
    }
    if (linkPreviewRequest?.token === request.token && linkPreviewRequest.text !== request.text) {
      linkPreviewRequest.controller.abort();
    }
    if (!active) return startRead(request, epoch, 'draft');
    if (pendingDraft && (pendingDraft.epoch !== epoch || pendingDraft.request.peerId !== request.peerId)) {
      return Promise.resolve({ status: 'busy' });
    }
    return new Promise(resolve => {
      pendingDraft?.resolve({ status: 'superseded' });
      pendingDraft = { request, epoch, resolve };
    });
  }

  function waitsForActive(operation) {
    return ((active?.operation === 'badge-store' || active?.operation === 'outbox-resume') &&
      operation !== 'badge-store' && operation !== 'outbox-resume') ||
      (active?.operation === 'friends' && operation === 'requests') ||
      (active?.operation === 'search' && operation !== 'search') ||
      (active?.operation === 'bookmarks' && operation !== 'bookmarks') ||
      (active?.operation === 'clear' && operation !== 'clear') ||
      (active?.operation === 'fingerprint' && operation === 'conversation') ||
      active?.operation === 'delivery-status' || active?.operation === 'conversation-updates' ||
      active?.operation === 'draft' || Boolean(pendingDraft);
  }

  async function waitForRead(request, epoch, operation) {
    while (waitsForActive(operation)) {
      if (!allowed(epoch)) return revokedStatus(epoch);
      await active.task;
    }
    return allowed(epoch) ? startRead(request, epoch, operation) : revokedStatus(epoch);
  }

  function finishRead() {
    active = undefined;
    const pending = pendingDraft;
    pendingDraft = undefined;
    if (!pending) return;
    const { request, epoch, resolve } = pending;
    resolve(allowed(epoch) ? startRead(request, epoch, 'draft') : revokedStatus(epoch));
  }

  function startRead(request, epoch, operation) {
    if (active) return Promise.resolve({ status: 'busy' });
    const task = readPage(request, epoch, operation).then(result => {
      if (onBadgeChanged && (['marked', 'initialized', 'removed', 'cleared'].includes(result.status) ||
          (operation === 'relationship-change' && result.status === 'updated') ||
          (operation === 'notification-set' && result.status === 'updated') ||
          (operation === 'request-resolve' && result.status === 'queued'))) {
        void Promise.resolve().then(() => onBadgeChanged()).catch(() => {});
      }
      return result;
    }).finally(finishRead);
    active = { task, operation };
    return task;
  }

  async function readBadgeSnapshot(canRead) {
    const epoch = revision;
    const canAcquire = () => {
      try { return allowed(epoch) && canRead() === true; } catch { return false; }
    };
    if (!canAcquire()) return null;
    let lease = current;
    if (lease && (await readIdentity())?.profileId !== lease.profileId) lease = undefined;
    if (!lease || current !== lease) {
      while (active && canAcquire()) await active.task;
      if (!canAcquire()) return null;
      const access = await read(canAcquire, 'badge-store');
      if (access.status !== 'badge-store') return null;
      lease = access.lease;
    }
    const mayScan = () => canAcquire() && current === lease;
    if (!mayScan()) return null;
    const pairs = new FriendsPairStore({ storage: lease.store, localProfileId: lease.profileId });
    const snapshot = await pairs.readBadgeSnapshot({ mayRead: mayScan, now });
    if (!snapshot || !mayScan()) return null;
    const activityRevision = await lease.store.transaction(tx =>
      mayScan() ? tx.readInboxActivityHead({ profileId: lease.profileId }) : null);
    if (activityRevision === null || !mayScan()) return null;
    const confirmed = await readIdentity();
    return mayScan() && confirmed?.profileId === lease.profileId ? { ...snapshot, activityRevision } : null;
  }

  return Object.freeze({
    ...(enableTypingPriorityCandidate && {
      typingOrdinaryIdle() {
        const lease = current;
        return !!lease?.typingPriority?.scopes() && lease.typingPriority.scheduler.idle();
      },
      async qualifyTypingOrdinaryIdle() {
        const lease = current;
        if (!lease?.typingPriority?.scopes()) return false;
        try {
          const identity = await readIdentity();
          if (current !== lease || identity?.profileId !== lease.profileId || !lease.typingPriority.scopes()) return false;
          return await lease.typingPriority.scheduler.qualify() && current === lease &&
            !!lease.typingPriority.scopes();
        } catch { return false; }
      },
    }),
    read: input => read(input, 'read'),
    search: input => read(input, 'search'),
    remove: input => read(input, 'remove'),
    clear: input => read(input, 'clear'),
    setBookmark: input => read(input, 'bookmark'),
    bookmarks: input => read(input, 'bookmarks'),
    getNotificationPreferences: input => read(input, 'notification-get'),
    setNotificationPreferences: input => read(input, 'notification-set'),
    getReadReceiptPreferences: input => read(input, 'read-receipt-get'),
    setReadReceiptPreferences: input => read(input, 'read-receipt-set'),
    list: input => read(input, 'list'),
    conversation: input => read(input, 'conversation'),
    resumeConversation: () => read(undefined, 'resume'),
    markConversationRead: token => read(token, 'mark'),
    friends: input => read(input, 'friends'),
    setContactAlias: input => read(input, 'alias'),
    setContactIdentityConfirmation: input => read(input, 'fingerprint'),
    setContactFavorite: input => read(input, 'favorite'),
    setContactHidden: input => read(input, 'hidden'),
    saveConversationDraft: input => read(input, 'draft'),
    prepareLinkPreview,
    sendConversation: input => read(input, 'send'),
    actOnInteractiveMessage: input => mutateInteractiveMessage(input, false),
    createInteractiveMessage: input => mutateInteractiveMessage(input, true),
    deliveryStatuses: input => read(input, 'delivery-status'),
    readConversationUpdates: input => read(input, 'conversation-updates'),
    requests: input => read(input, 'requests'),
    resolveRequest: input => read(input, 'request-resolve'),
    cancelLocalRequest: input => read(input, 'request-cancel-local'),
    blocked: input => read(input, 'blocked'),
    getRelationship: input => read(input, 'relationship-get'),
    changeRelationship: input => read(input, 'relationship-change'),
    initialize: () => read(undefined, 'initialize'),
    readBadgeSnapshot,
    readNotificationTarget,
    markNotificationRead,
    saveAttachment,
    requestAttachmentDownload,
    previewAttachment,
    queueAttachment,
    queueVoiceAttachment,
    galleryAction,
    retryAttachment,
    retryText,
    restorePendingTextDraft,
    mutateText,
    setSharedPin,
    readSharedPins,
    listSharedPins,
    resumeOutbox,
    withRelaySelectionAccess,
    withOwnDeviceRelayAccess,
    ownRelationshipClosed,
    inspectSignalSetup,
    listAlternateDevices: (input, confirm) => alternateDeviceAction(input, confirm),
    requestAlternateDevice: (input, confirm) => alternateDeviceAction(input, confirm, true),
    listAlternateInvitations: (input, confirm) => alternateInvitationAction(input, confirm),
    acceptAlternateInvitation: (input, confirm) => alternateInvitationAction(input, confirm, true),
    listAlternateSendTarget: (input, confirm) => listAddressedSendTarget(input, confirm),
    listStandbySendTarget: (input, confirm) => listAddressedSendTarget(input, confirm, true),
    sendStandbyText: (input, confirm) => typeof confirm === 'function' && confirm()
      ? read(input, 'send', confirm, true) : Promise.resolve({ status: 'locked' }),
    sendAlternateText: (input, confirm) => typeof confirm === 'function' && confirm()
      ? read(input, 'send', confirm) : Promise.resolve({ status: 'locked' }),
    relayDiagnostics,
    probeRelaySelection,
    listRelayCandidates: (input, scope) => relayCandidateAction(input, scope, false),
    checkRelayCandidate: (input, scope) => relayCandidateAction(input, scope, true),
    offerRelayCandidate,
    confirmRelayCandidate,
    // Main-process only: a renderer token selects one currently open Friends
    // conversation. Every asynchronous typing operation retains this live
    // predicate and must separately verify its exact device/Relay grant.
    async withTypingAudience(request, work) {
      const epoch = revision;
      const slot = deliverySlot;
      const lease = current;
      if (typeof work !== 'function' || !slot || !lease || !allowed(epoch) ||
          request?.token !== slot.token || request?.peerId !== slot.peerId ||
          slot.temporaryTextOnly || slot.profileId !== lease.profileId) return null;
      const live = () => allowed(epoch) && deliverySlot === slot && current === lease &&
        !slot.temporaryTextOnly;
      const identity = await readIdentity();
      if (!live() || identity?.profileId !== slot.profileId) return null;
      const pairs = new FriendsPairStore({ storage: lease.store, localProfileId: slot.profileId });
      const verifyPair = async tx => {
        if (!live()) return false;
        const pair = await readCurrentFriend(tx, pairs, slot.profileId, slot.peerId);
        return pair?.friendSinceMs === slot.friendSinceMs && pair.revision === slot.pairRevision &&
          acceptedFriendsEpisode(pair, slot.profileId, slot.peerId) === episodeId && live();
      };
      const pair = await lease.store.transaction(tx => readCurrentFriend(tx, pairs, slot.profileId, slot.peerId));
      const episodeId = pair && acceptedFriendsEpisode(pair, slot.profileId, slot.peerId);
      if (!live() || !episodeId || pair.friendSinceMs !== slot.friendSinceMs ||
          pair.revision !== slot.pairRevision) return null;
      return work(Object.freeze({ storage: lease.store, profileId: slot.profileId,
        peerId: slot.peerId, friendSinceMs: slot.friendSinceMs,
        pairRevision: slot.pairRevision, episodeId, verifyPair, requireCurrent: live }));
    },
    getPeerProfile: (input, confirm) => peerProfileAction(input, confirm),
    shareProfile: (input, confirm) => peerProfileAction(input, confirm, 'share'),
    getProfilePublication: (input, confirm) => peerProfileAction(input, confirm, 'progress'),
    guardReply({ delivery = false } = {}) {
      const epoch = revision;
      const scope = deliverySlot;
      return () => allowed(epoch) && (!delivery || deliverySlot === scope);
    },
    invalidate,
    close() {
      ended = true;
      sendIntents.clear();
      return invalidate();
    },
  });
}

function registerFriendsHistoryIPC({ ipcMain, authorized, history, clipboard, captureAttachmentDocument,
  captureGalleryDocument, confirmRelayCandidate, onPawActivity }) {
  const pawActivityMethods = new Set(['sendConversation', 'createInteractiveMessage', 'actOnInteractiveMessage']);
  for (const [channel, method, arity] of [
    ['friends-history-read', 'read', 1],
    ['friends-history-search', 'search', 1],
    ['friends-history-remove', 'remove', 1],
    ['friends-history-clear', 'clear', 1],
    ['friends-history-bookmark-set', 'setBookmark', 1],
    ['friends-history-bookmark-list', 'bookmarks', 1],
    ['friends-notification-preferences-get', 'getNotificationPreferences', 1],
    ['friends-notification-preferences-set', 'setNotificationPreferences', 1],
    ['friends-read-receipt-preferences-get', 'getReadReceiptPreferences', 1],
    ['friends-read-receipt-preferences-set', 'setReadReceiptPreferences', 1],
    ['friends-conversations-list', 'list', 1],
    ['friends-conversation-open', 'conversation', 1],
    ['friends-conversation-resume', 'resumeConversation', 0],
    ['friends-conversation-mark-read', 'markConversationRead', 1],
    ['friends-conversation-draft-save', 'saveConversationDraft', 1],
    ['friends-conversation-send', 'sendConversation', 1],
    ['friends-interactive-act', 'actOnInteractiveMessage', 1],
    ['friends-interactive-create', 'createInteractiveMessage', 1],
    ['friends-conversation-delivery-status', 'deliveryStatuses', 1],
    ['friends-conversation-updates', 'readConversationUpdates', 1],
    ['friends-contacts-list', 'friends', 1],
    ['friends-contact-alias-set', 'setContactAlias', 1],
    ['friends-contact-identity-confirmation-set', 'setContactIdentityConfirmation', 1],
    ['friends-contact-favorite-set', 'setContactFavorite', 1],
    ['friends-contact-hidden-set', 'setContactHidden', 1],
    ['friends-requests-list', 'requests', 1],
    ['friends-request-resolve', 'resolveRequest', 1],
    ['friends-request-cancel-local', 'cancelLocalRequest', 1],
    ['friends-blocked-list', 'blocked', 1],
    ['friends-relationship-get', 'getRelationship', 1],
    ['friends-relationship-change', 'changeRelationship', 1],
    ['friends-storage-initialize', 'initialize', 0],
  ]) {
    ipcMain.handle(channel, async (event, ...args) => {
      authorized(event);
      if (args.length !== arity) return { status: 'invalid-request' };
      const mayReply = history.guardReply();
      const result = await history[method](...args);
      authorized(event);
      // Future result kinds can contain protected data too. Check the original
      // access generation for every reply instead of maintaining a status list.
      if (!mayReply()) return { status: 'locked' };
      if (result.status === 'queued' && pawActivityMethods.has(method) && onPawActivity) {
        void Promise.resolve().then(() => { if (mayReply()) return onPawActivity(mayReply); }).catch(() => {});
      }
      return result;
    });
  }
  for (const [channel, method, check] of [
    ['friends-relay-candidates-list', 'listRelayCandidates', false],
    ['friends-relay-candidate-check', 'checkRelayCandidate', true],
    ['friends-relay-candidate-offer', 'offerRelayCandidate', true],
  ]) {
    ipcMain.handle(channel, async (event, ...args) => {
      authorized(event);
      const input = args.length === 1 ? readRelayCandidateRequest(args[0], check) : null;
      if (!input) return { status: 'invalid-request' };
      if (!captureAttachmentDocument || typeof history[method] !== 'function') return { status: 'unavailable' };
      let document;
      try { document = captureAttachmentDocument(event); } catch { return { status: 'locked' }; }
      if (!document.confirm()) return { status: 'locked' };
      const result = await history[method](input, document.confirm);
      authorized(event);
      return document.confirm() ? result : { status: 'locked' };
    });
  }
  ipcMain.handle('friends-link-preview-prepare', async (event, ...args) => {
    authorized(event);
    if (args.length !== 1 || typeof captureAttachmentDocument !== 'function') return { status: 'unavailable' };
    let confirm;
    try { ({ confirm } = captureAttachmentDocument(event)); } catch { return { status: 'locked' }; }
    const mayReply = history.guardReply();
    const live = () => mayReply() && confirm();
    if (!live()) return { status: 'locked' };
    const response = await history.prepareLinkPreview(args[0], live);
    authorized(event);
    if (!live()) return { status: 'locked' };
    if (response?.status === 'ready' && validDraftText(response.text)) return { status: 'ready', text: response.text };
    return { status: ['none', 'locked'].includes(response?.status) ? response.status : 'unavailable' };
  });
  ipcMain.handle('friends-relay-candidate-confirm', async (event, ...args) => {
    authorized(event);
    const input = args.length === 1 ? readRelayCandidateRequest(args[0], true) : null;
    if (!input) return { status: 'invalid-request' };
    if (!captureAttachmentDocument || typeof history.confirmRelayCandidate !== 'function' ||
        typeof confirmRelayCandidate !== 'function') return { status: 'unavailable' };
    let document;
    try { document = captureAttachmentDocument(event); } catch { return { status: 'locked' }; }
    if (!document.confirm()) return { status: 'locked' };
    const result = await history.confirmRelayCandidate(input, document.confirm, confirmRelayCandidate);
    authorized(event);
    return document.confirm() ? result : { status: 'locked' };
  });
  for (const [channel, method] of [
    ['friends-conversation-retry-text', 'retryText'],
    ['friends-conversation-restore-pending-draft', 'restorePendingTextDraft'],
    ['friends-conversation-mutate-text', 'mutateText'],
    ['friends-conversation-set-pin', 'setSharedPin'], ['friends-conversation-read-pins', 'readSharedPins'],
    ['friends-conversation-list-pins', 'listSharedPins'],
  ]) {
    ipcMain.handle(channel, async (event, ...args) => {
      authorized(event);
      if (args.length !== 1) return { status: 'invalid-request' };
      if (typeof captureAttachmentDocument !== 'function' || typeof history[method] !== 'function') return { status: 'unavailable' };
      let confirm;
      try { ({ confirm } = captureAttachmentDocument(event)); } catch { return { status: 'locked' }; }
      if (typeof confirm !== 'function') return { status: 'locked' };
      const mayReply = history.guardReply({ delivery: true });
      const live = () => mayReply() && confirm();
      if (!live()) return { status: 'locked' };
      const result = await history[method](args[0], live);
      authorized(event);
      return live() ? result : { status: 'locked' };
    });
  }
  for (const [channel, method, sendsText] of [
    ['friends-alternate-devices', 'listAlternateDevices'],
    ['friends-alternate-request', 'requestAlternateDevice'],
    ['friends-alternate-invitations', 'listAlternateInvitations'],
    ['friends-alternate-accept', 'acceptAlternateInvitation'],
    ['friends-alternate-send-target', 'listAlternateSendTarget'],
    ['friends-alternate-send', 'sendAlternateText', true],
    ['friends-standby-send-target', 'listStandbySendTarget'],
    ['friends-standby-send', 'sendStandbyText', true],
    ['friends-relay-diagnostics', 'relayDiagnostics'],
  ]) {
    ipcMain.handle(channel, async (event, ...args) => {
      authorized(event);
      const input = args.length === 1 ? (sendsText ? readDraftRequest(args[0]) : readAlternateIPCRequest(args[0])) : null;
      if (!input || !captureAttachmentDocument || typeof history[method] !== 'function') return { status: 'unavailable' };
      let scope;
      try { scope = captureAttachmentDocument(event); } catch { return { status: 'locked' }; }
      if (!scope.confirm()) return { status: 'locked' };
      const result = await history[method]({ peerId: input.peerId, token: input.token, ...(sendsText && { text: input.text }) }, scope.confirm);
      authorized(event);
      if (!scope.confirm()) return { status: 'locked' };
      if (method === 'sendStandbyText' && result.status === 'queued' && onPawActivity) {
        void Promise.resolve().then(() => { if (scope.confirm()) return onPawActivity(() => scope.confirm()); }).catch(() => {});
      }
      return result;
    });
  }
  for (const [channel, method] of [
    ['friends-peer-profile-get', 'getPeerProfile'], ['friends-peer-profile-share', 'shareProfile'],
    ['friends-peer-profile-publication', 'getProfilePublication'],
  ]) {
    ipcMain.handle(channel, async (event, ...args) => {
      authorized(event);
      const [peerId] = args;
      if (args.length !== 1 || typeof peerId !== 'string' || !profilePattern.test(peerId) ||
          !captureAttachmentDocument || typeof history[method] !== 'function') return { status: 'unavailable' };
      let scope;
      try { scope = captureAttachmentDocument(event); } catch { return { status: 'locked' }; }
      if (!scope.confirm()) return { status: 'locked' };
      const result = await history[method]({ peerId }, scope.confirm);
      authorized(event);
      return scope.confirm() ? result : { status: 'locked' };
    });
  }
  ipcMain.handle('friends-relay-selection-probe', async (event, ...args) => {
    authorized(event);
    const [input] = args;
    if (args.length !== 1 || !input || typeof input !== 'object' || Reflect.ownKeys(input).length !== 2 ||
        !Object.hasOwn(input, 'peerId') || !Object.hasOwn(input, 'route') || typeof input.peerId !== 'string' ||
        !profilePattern.test(input.peerId) || !captureAttachmentDocument ||
        typeof history.probeRelaySelection !== 'function') return { status: 'unavailable' };
    const route = readPrivateContactCardRoutes([input.route])?.[0];
    if (!route || !profilePattern.test(route.generationId)) return { status: 'unavailable' };
    let scope;
    try { scope = captureAttachmentDocument(event); } catch { return { status: 'locked' }; }
    const mayReply = history.guardReply();
    if (!scope.confirm() || !mayReply()) return { status: 'locked' };
    const result = await history.probeRelaySelection({ peerId: input.peerId, route }, scope.confirm);
    authorized(event);
    return scope.confirm() && mayReply() ? result : { status: 'locked' };
  });
  ipcMain.handle('friends-message-text-copy', async (event, ...args) => {
    authorized(event);
    const [text] = args;
    if (args.length !== 1 || typeof text !== 'string' || !text || text.length > maxClipboardTextBytes ||
        Buffer.byteLength(text, 'utf8') > maxClipboardTextBytes) throw new Error('FRIENDS_MESSAGE_COPY_INVALID_INPUT');
    const mayCopy = history.guardReply();
    if (!mayCopy()) throw new Error('FRIENDS_MESSAGE_COPY_UNAVAILABLE');
    await clipboard.writeText(text);
  });
  for (const [channel, fields, method, success, modal] of [
    ['friends-attachment-save', ['messageId'], 'saveAttachment', 'saved', true],
    ['friends-attachment-request-download', ['messageId'], 'requestAttachmentDownload', 'queued', false],
    ['friends-attachment-queue', ['token'], 'queueAttachment', 'queued', true],
    ['friends-attachment-retry', ['messageId', 'token'], 'retryAttachment', 'queued', false],
  ]) {
    ipcMain.handle(channel, async (event, ...args) => {
      authorized(event);
      const selection = args.length === 1 ? (method === 'requestAttachmentDownload'
        ? readAttachmentDownloadSelection(args[0]) : readAttachmentSelection(args[0], fields)) : null;
      if (!selection || !captureAttachmentDocument) return { status: 'unavailable' };
      let scope;
      try { scope = captureAttachmentDocument(event); } catch { return { status: 'locked' }; }
      const { confirm, notify } = scope;
      const result = await history[method](selection, confirm);
      authorized(event);
      if (!confirm()) return { status: 'locked' };
      if (method === 'requestAttachmentDownload' && selection.recover === true && result?.status === 'recovering' &&
          validReceivedAt(result.expiresAtMs)) return { status: 'recovering', expiresAtMs: result.expiresAtMs };
      const accepted = [success, 'none', 'locked', ...(modal ? ['cancelled'] : []),
        ...(method === 'requestAttachmentDownload' ? ['expired'] : [])];
      const status = accepted.includes(result?.status) ? result.status : 'unavailable';
      if (modal && (status === success || status === 'unavailable')) {
        try { notify?.(status, method); } catch { /* The native window can close before feedback. */ }
      }
      return { status };
    });
  }
  ipcMain.handle('friends-voice-queue', async (event, ...args) => {
    authorized(event);
    const selection = args.length === 1 ? readVoiceAttachmentSelection(args[0]) : null;
    if (!selection || !captureAttachmentDocument) return { status: 'unavailable' };
    let confirm;
    try {
      try { ({ confirm } = captureAttachmentDocument(event)); } catch { return { status: 'locked' }; }
      const mayReply = history.guardReply();
      const live = () => confirm() && mayReply();
      if (!live()) return { status: 'locked' };
      const result = await history.queueVoiceAttachment(args[0], live);
      authorized(event);
      if (!live()) return { status: 'locked' };
      return { status: ['queued', 'none', 'locked'].includes(result?.status) ? result.status : 'unavailable' };
    } finally { selection.voice.bytes.fill(0); }
  });
  for (const action of captureGalleryDocument ? ['get', 'select', 'paste', 'remove', 'cancel', 'send', 'close'] : []) {
    ipcMain.handle(`friends-gallery-${action}`, async (event, ...args) => {
      authorized(event);
      const request = args.length === 1 ? readGalleryAction(args[0], action) : null;
      if (!request || typeof history.galleryAction !== 'function') return { status: 'unavailable' };
      let document;
      let result;
      try {
        try { document = captureGalleryDocument(event); } catch { return { status: 'locked' }; }
        result = await history.galleryAction(action, request, document);
        authorized(event);
        if (!document.confirm() || !document.foreground()) return { status: 'locked' };
      } finally {
        for (const file of request.files ?? []) file.bytes.fill(0);
      }
      if (result?.status === 'selected' && ['get', 'select', 'paste', 'remove'].includes(action)) {
        if (typeof result.token !== 'string' || result.token.length !== 32 || !cursorPattern.test(result.token) ||
            !Array.isArray(result.attachments) || result.attachments.length < 1 || result.attachments.length > maxGalleryFiles) {
          return { status: 'unavailable' };
        }
        try {
          const seen = new Set();
          const single = result.single === true && result.attachments.length === 1;
          const attachments = result.attachments.map(({ attachmentId, name, bytes, mediaType }) => {
            const generic = single && mediaType === 'application/octet-stream';
            if (typeof attachmentId !== 'string' || attachmentId.length !== 64 || !profilePattern.test(attachmentId) || seen.has(attachmentId) ||
                typeof name !== 'string' || /\p{Bidi_Control}/u.test(name) || !Number.isSafeInteger(bytes) || bytes <= 0 ||
                !(generic || attachmentPreviewMedia.includes(mediaType) || isFriendsVideoMedia(mediaType))) throw new Error('Invalid Paw gallery item');
            seen.add(attachmentId);
            const kind = generic ? 'file' : isFriendsVideoMedia(mediaType) ? 'video' : 'image';
            projectHistoryAttachment({ name, bytes, mediaType, kind });
            return { attachmentId, name, bytes, mediaType };
          });
          return { status: 'selected', draftToken: result.token, attachments, ...(single && { single: true }) };
        } catch { return { status: 'unavailable' }; }
      }
      const terminal = action === 'send' ? 'queued' : action === 'get' ? 'none' : 'cancelled';
      if (action === 'send' && result?.status === 'queued') {
        onPawActivity?.(() => document.confirm() && document.foreground());
      }
      return { status: [terminal, 'locked', 'busy'].includes(result?.status) ? result.status : 'unavailable' };
    });
  }
  ipcMain.handle('friends-attachment-preview', async (event, ...args) => {
    authorized(event);
    const selection = args.length === 1 ? readAttachmentPreviewSelection(args[0]) : null;
    if (!selection || !captureAttachmentDocument) return { status: 'unavailable' };
    let confirm;
    try { ({ confirm } = captureAttachmentDocument(event)); } catch { return { status: 'locked' }; }
    const mayReply = history.guardReply();
    let result;
    let handedOff = false;
    try {
      result = await history.previewAttachment(selection, confirm);
      authorized(event);
      if (!confirm() || !mayReply()) return { status: 'locked' };
      if (result?.status === 'ready' && validAttachmentPreview(result, selection.thumbnail)) {
        handedOff = true;
        return { status: 'ready', mediaType: result.mediaType, bytes: result.bytes, ...(result.kind !== undefined && { kind: result.kind }) };
      }
      return { status: ['none', 'locked'].includes(result?.status) ? result.status : 'unavailable' };
    } finally {
      if (!handedOff) clearAttachmentPreview(result);
    }
  });
}

module.exports = { createFriendsHistoryService, registerFriendsHistoryIPC };
