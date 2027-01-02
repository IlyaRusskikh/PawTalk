'use strict';

const { createHash, randomBytes } = require('node:crypto');
const path = require('node:path');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { readOwnDeviceSyncAuthority, readOwnDeviceSyncContext, sameOwnDeviceSyncContext } = require('./friends-own-device-sync-authority.cjs');
const { captureFriendsHistoryTransferTextFromTransaction, readFriendsHistoryTransferRows,
  isFriendsHistoryTransferSelection, friendsHistoryTextSnapshotDigest, readFriendsHistoryTextReview,
  friendsHistoryTextPacket, splitFriendsHistoryTextPages, maxHistoryPages, maxHistoryPlaintextBytes, maxReviewedHistoryRows } =
  require('./friends-history-transfer.cjs');
const { permitsEstablishedOwnDeviceSync, temporaryOwnDeviceStateBinding, ownDeviceSignalState } = require('./dm-own-device-bootstrap.cjs');
const { createOwnSharedPinTransfer } = require('./dm-own-shared-pin.cjs');
const { createOwnSharedUnpinTransfer } = require('./dm-own-shared-unpin.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { readFriendsRelationshipEvidenceFromTransaction, stageFriendsRelationshipEvidenceFromTransaction,
  clearFriendsRelationshipProofFromTransaction } =
  require('./friends-relationship-proof.cjs');
const { listOutboundFriendsClosuresFromTransaction, applyFriendsClosureFromTransaction } = require('./friends-relationship-closure.cjs');
const { queueFriendsConsentRevocationsFromTransaction } = require('./friends-consent-revocations.cjs');
const { readTemporaryIncomingRoom } = require('./friends-first-contact-inbox.cjs');
const { encodeOwnPresenceRequestEnvelope, encodeOwnPresenceConfirmation, encodeOwnPresenceActivityEnvelope,
  ownPresenceAuthorizationDigest } = require('./presence/dm-own-presence-policy-envelope.cjs');
const { createFriendsOwnPresenceActivityState } = require('./presence/friends-own-presence-activity-state.cjs');
const { isFriendsOwnPresencePolicy } = require('./presence/friends-own-presence-policy.cjs');
const { createPresencePublisherHandoff, AwaitingPublisherPage } = require('./presence/friends-presence-publisher-handoff.cjs');
const { captureArchivedFriendsAttachment, readArchivedFriendsAttachment, decodeArchiveChunk, chunkLength } =
  require('./friends-history-attachment-transfer.cjs');
const { captureVerifiedOwnPreviewTransfer, readOwnPreviewTransfer, ownPreviewPage, splitOwnPreviewTransfer } =
  require('./friends-own-preview-transfer.cjs');
const { readOwnContentReceipt, recordOwnContentReceipt } = require('./friends-own-content-receipts.cjs');

const sent = 'own-device-profile-outbox';
const received = 'own-device-profile-inbox';
const maxPacketBytes = 2048;
const maxStoredBytes = 16 * 1024;
const maxSeen = 32;
const maxInteractivePages = 96;
const maxOfferRevisions = 24;
const historyPages = 'own-device-history-pages';
const historySelection = 'own-device-history-selection';
const maxHistorySelectionBytes = maxReviewedHistoryRows * 76 + 256;
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isOperation = value => typeof value === 'string' && value.length === 32 && !/[^a-f0-9]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const unavailable = Object.freeze({ status: 'unavailable' });
const retry = Object.freeze({ status: 'retry' });

class ScopeLost extends Error {}
class HistoryTooLarge extends Error {}
const invalid = () => new Error('Invalid protected own-device sync record');

function exact(value, fields) {
  return !!value && typeof value === 'object' && !Array.isArray(value) &&
    Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function normalizeNickname(input) {
  if (typeof input !== 'string' || input.length > 64) throw invalid();
  const normalized = input.normalize('NFC').trim();
  if (normalized.length > 64 || /[\p{Cc}\p{Cs}\p{Bidi_Control}\u2028\u2029]/u.test(input)) throw invalid();
  return normalized;
}

function contextDigest(context) {
  const { profileId, senderDeviceId, recipientDeviceId, rosterHead, route, temporaryRoom, routeRevision } = context;
  if (temporaryRoom) return digest(signatureFrame('pawtalk-friends-own-device-temporary-nickname-v1', profileId, senderDeviceId, recipientDeviceId,
    rosterHead, temporaryRoom.relayId, temporaryRoom.generationId, String(routeRevision), String(context.expiresAtMs)));
  return digest(signatureFrame('pawtalk-friends-own-device-nickname-v1', profileId, senderDeviceId, recipientDeviceId,
    rosterHead, route.origin, route.relayId, route.generationId, route.tlsFingerprint, String(routeRevision), String(context.expiresAtMs)));
}

function packetBody(binding, envelopeId, expiresAtMs, revision, nickname) {
  if (!isId(envelopeId) || !positive(expiresAtMs) || !positive(revision)) throw invalid();
  return { version: 1, kind: 'own-profile-nickname', binding, envelopeId, expiresAtMs, revision,
    nickname: normalizeNickname(nickname) };
}

function readBody(bytes, binding, reference) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > maxPacketBytes) throw invalid();
  const parsed = JSON.parse(bytes.toString('utf8'));
  const expected = packetBody(binding, reference.envelopeId, reference.expiresAtMs, parsed?.revision, parsed?.nickname);
  const encoded = Buffer.from(JSON.stringify(expected));
  try {
    if (!bytes.equals(encoded)) throw invalid();
    return expected;
  } finally {
    encoded.fill(0);
  }
}

function offerPacket(binding, envelopeId, expiresAtMs, revision, offer) {
  const thumbnail = offer?.category === 'thumbnail';
  const interactive = offer?.category === 'poll' || offer?.category === 'checklist';
  if (!isId(envelopeId) || !positive(expiresAtMs) || !positive(revision) || revision > maxOfferRevisions ||
      !exact(offer, ['category', 'peerId', 'episodeId', 'transferId',
        ...(thumbnail ? ['messageId'] : interactive ? ['eventId'] : ['snapshotDigest', 'rowCount'])]) ||
      !['text-history', 'thumbnail', 'poll', 'checklist'].includes(offer.category) || ![offer.peerId, offer.episodeId].every(isId) ||
      !isOperation(offer.transferId) || (thumbnail ? !isId(offer.messageId) :
        interactive && !isId(offer.eventId) || !interactive && !thumbnail &&
        (!isId(offer.snapshotDigest) || !positive(offer.rowCount) || offer.rowCount > maxReviewedHistoryRows))) throw invalid();
  return { version: 1, kind: 'own-history-offer', binding, envelopeId, expiresAtMs, revision,
    offer: { category: offer.category, peerId: offer.peerId, episodeId: offer.episodeId,
      transferId: offer.transferId, ...(thumbnail ? { messageId: offer.messageId } : interactive ? { eventId: offer.eventId } :
        { snapshotDigest: offer.snapshotDigest, rowCount: offer.rowCount }) } };
}

function readOfferPacket(bytes, binding, envelopeId, expiresAtMs) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > maxPacketBytes) throw invalid();
  const parsed = JSON.parse(bytes.toString('utf8'));
  const expected = offerPacket(binding, envelopeId, expiresAtMs, parsed?.revision, parsed?.offer);
  const canonical = Buffer.from(JSON.stringify(expected));
  try { if (!bytes.equals(canonical)) throw invalid(); return expected; }
  finally { canonical.fill(0); }
}

function contentPacket(binding, envelopeId, expiresAtMs, kind, payload) {
  if (![binding, envelopeId].every(isId) || !positive(expiresAtMs) ||
      !['consent-vote', 'transfer-offer', 'transfer-page', 'transfer-receipt',
        'text-manifest', 'text-segment', 'text-page',
        'interactive-manifest', 'interactive-page', 'interactive-receipt'].includes(kind) ||
      payload === null || typeof payload !== 'object' || Array.isArray(payload)) throw invalid();
  if (kind === 'consent-vote' && (!exact(payload, ['approvalDigest', 'deviceId', 'signature']) ||
      ![payload.approvalDigest, payload.deviceId].every(isId) ||
      typeof payload.signature !== 'string' || payload.signature.length !== 86 ||
      Buffer.from(payload.signature, 'base64url').toString('base64url') !== payload.signature)) throw invalid();
  const body = JSON.stringify(payload);
  if (Buffer.byteLength(body) > 1024) throw invalid();
  return { version: 1, kind, binding, envelopeId, expiresAtMs,
    digest: digest(signatureFrame('pawtalk-own-content-payload-v1', kind, body)), payload };
}

function readContentPacket(bytes, binding, envelopeId, expiresAtMs) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > maxPacketBytes) throw invalid();
  const parsed = JSON.parse(bytes.toString('utf8'));
  const expected = contentPacket(binding, envelopeId, expiresAtMs, parsed?.kind, parsed?.payload);
  const canonical = Buffer.from(JSON.stringify(expected));
  try { if (!bytes.equals(canonical)) throw invalid(); return expected; }
  finally { canonical.fill(0); }
}

function completionPacket(binding, envelopeId, expiresAtMs, revision, scope) {
  if (!isId(envelopeId) || !positive(expiresAtMs) || !positive(revision) || revision > maxOfferRevisions ||
      !exact(scope, ['peerId', 'episodeId', 'transferId', 'eventId', 'snapshotDigest']) ||
      ![scope.peerId, scope.episodeId, scope.eventId, scope.snapshotDigest].every(isId) ||
      !isOperation(scope.transferId)) throw invalid();
  return { version: 1, kind: 'own-interactive-author-completion', binding, envelopeId,
    expiresAtMs, revision, ...scope };
}

function readCompletionPacket(bytes, binding, envelopeId, expiresAtMs, scope) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > maxPacketBytes) throw invalid();
  const parsed = JSON.parse(bytes.toString('utf8'));
  const expected = completionPacket(binding, envelopeId, expiresAtMs, parsed?.revision, scope);
  const canonical = Buffer.from(JSON.stringify(expected));
  try { if (!bytes.equals(canonical)) throw invalid(); return expected; }
  finally { canonical.fill(0); }
}

function packetBytes(encoded) {
  if (typeof encoded !== 'string' || !encoded.length || encoded.length > Math.ceil(maxPacketBytes / 3) * 4) throw invalid();
  const result = Buffer.from(encoded, 'base64');
  if (!result.length || result.length > maxPacketBytes || result.toString('base64') !== encoded) throw invalid();
  return result;
}

function readSent(row, publisher, activity, history) {
  const savedActivityPolicy = activity && row != null && Object.hasOwn(row, 'activityPolicyRevision');
  const savedActivitySource = savedActivityPolicy && Object.hasOwn(row, 'activityObservedAtMs');
  const savedClockFloor = activity && row != null && Object.hasOwn(row, 'clockFloorAtMs');
  const reviewed = history && row != null && Object.hasOwn(row, 'reviewedRowCount');
  if (!exact(row, ['version', 'binding', 'operationId', 'envelopeId', 'expiresAtMs', 'revision', 'bodyDigest', 'ciphertext', 'accepted',
    ...(publisher ? ['page', 'chainDigest'] : []), ...(savedActivityPolicy ? ['activityPolicyRevision'] : []),
    ...(savedActivitySource ? ['activityObservedAtMs', 'activitySharesTimestamp'] : []), ...(savedClockFloor ? ['clockFloorAtMs'] : []),
    ...(reviewed ? ['reviewedRowCount'] : [])]) ||
      row.version !== 1 || ![row.binding, row.envelopeId, row.bodyDigest].every(isId) || !isOperation(row.operationId) ||
      !positive(row.expiresAtMs) || !positive(row.revision) || (publisher && (!positive(row.page) || !isId(row.chainDigest))) ||
      (savedActivityPolicy && !positive(row.activityPolicyRevision)) ||
      (savedActivitySource && (!positive(row.activityObservedAtMs) || row.activityObservedAtMs >= row.expiresAtMs ||
        typeof row.activitySharesTimestamp !== 'boolean')) ||
      (savedClockFloor && !positive(row.clockFloorAtMs)) || (reviewed && !positive(row.reviewedRowCount)) ||
      typeof row.accepted !== 'boolean') throw invalid();
  packetBytes(row.ciphertext);
  return row;
}

function readReceived(row, history, sharedPin, presence, relationship, sharedUnpin, offer, interactive, completion, contentInbox) {
  const field = contentInbox ? 'contentDigest' : completion ? 'completionDigest' : offer ? 'offerDigest' : sharedUnpin ? 'unpinDigest' : relationship ? 'relationshipDigest' : presence ? 'presenceDigest'
    : sharedPin ? 'sharedPinDigest' : history ? 'historyDigest' : 'nickname';
  const reviewed = history && row && Object.hasOwn(row, 'reviewedRowCount');
  if (!exact(row, ['version', 'revision', 'binding', field, 'seen', ...(history ? ['pageCount', 'historyExpiresAtMs'] : []),
    ...(interactive ? ['importComplete'] : []), ...(reviewed ? ['reviewedRowCount'] : [])]) ||
      row.version !== (contentInbox ? 10 : completion ? 8 : offer ? 7 : sharedUnpin ? 6 : relationship ? 5 : presence ? 4 : sharedPin ? 3 : history ? 2 : 1) || !positive(row.revision) ||
      !isId(row.binding) || (sharedPin ? row.revision !== 1 || !isId(row.sharedPinDigest) :
        history || presence || relationship || sharedUnpin || offer || completion || contentInbox ? !isId(row[field]) : normalizeNickname(row.nickname) !== row.nickname) ||
      (interactive && typeof row.importComplete !== 'boolean') ||
      (history && (!positive(row.pageCount) || row.pageCount > (interactive ? maxInteractivePages : maxHistoryPages) || row.revision > row.pageCount ||
        !positive(row.historyExpiresAtMs) || (reviewed && (!positive(row.reviewedRowCount) || row.reviewedRowCount < row.pageCount)))) ||
      !Array.isArray(row.seen) || row.seen.length < 1 || row.seen.length > maxSeen) throw invalid();
  const ids = new Set();
  for (const seen of row.seen) {
    if (!exact(seen, ['binding', 'envelopeId', 'expiresAtMs', 'digest']) ||
        ![seen.binding, seen.envelopeId, seen.digest].every(isId) || !positive(seen.expiresAtMs) ||
        ids.has(seen.envelopeId)) throw invalid();
    ids.add(seen.envelopeId);
  }
  return row;
}

function discoveredRelationshipPeer(evidence, profileId) {
  if (!Array.isArray(evidence?.requests) || evidence.requests.length < 1 || evidence.requests.length > 2) throw invalid();
  for (const { request, acceptance } of evidence.requests) {
    const party = request?.recipientProfileId === profileId ? { id: request.senderProfileId, root: request.senderRoot }
      : request?.senderProfileId === profileId ? { id: acceptance?.actorProfileId, root: acceptance?.actorRoot } : null;
    if (party && isId(party.id) && party.id !== profileId && friendsProfileIdForRoot(party.root) === party.id) return party;
  }
  throw invalid();
}

function readRelationshipClosure(input) {
  if (!exact(input, ['peerProfileId', 'episodeId', 'action']) || !isId(input.peerProfileId) || !isId(input.episodeId) ||
      !['remove', 'block'].includes(input.action)) return null;
  return Object.freeze({ peerProfileId: input.peerProfileId, episodeId: input.episodeId, action: input.action });
}

async function readState(tx, namespace, key, validate, limit = maxStoredBytes) {
  const stored = await tx.getState(namespace, key);
  if (stored === null) return null;
  try {
    if (!Buffer.isBuffer(stored) || !stored.length || stored.length > limit) throw invalid();
    const parsed = validate(JSON.parse(stored.toString('utf8')));
    const canonical = Buffer.from(JSON.stringify(parsed), 'utf8');
    try {
      if (!stored.equals(canonical)) throw invalid();
      return parsed;
    } finally {
      canonical.fill(0);
    }
  } finally {
    if (Buffer.isBuffer(stored)) stored.fill(0);
  }
}

async function writeState(tx, namespace, key, value, limit = maxStoredBytes) {
  const bytes = Buffer.from(JSON.stringify(value));
  try {
    if (bytes.length > limit) throw invalid();
    await tx.putState(namespace, key, bytes);
  } finally {
    bytes.fill(0);
  }
}

// No public endpoint or mailbox discovery is defined here. The supplied
// transport belongs to the trusted owner and has already authenticated this
// role, exact device, pinned route and scope revision. It must only start a
// network request inside the provided synchronous handoff callback.
function createDMOwnDeviceSync({ api, storage, capability, clock = Date.now, history, sharedPin, sharedUnpin, presenceChange,
  relationship, preview, offer, interactive, interactiveCompletion, contentInbox, contentOutbox }) {
  const authority = readOwnDeviceSyncAuthority(capability);
  if (!authority || typeof storage?.transaction !== 'function' || typeof storage.delivery !== 'function' ||
      !Number.isInteger(api?.CiphertextMessageType?.Whisper) || typeof clock !== 'function' ||
      [history, sharedPin, sharedUnpin, presenceChange, relationship, preview, offer,
        interactive, interactiveCompletion, contentInbox, contentOutbox].filter(value => value !== undefined).length > 1) throw invalid();
  const { context, role, deviceId } = capability;
  const { profileId, senderDeviceId, recipientDeviceId } = context;
  // The content-purpose receive lane decrypts one envelope before selecting
  // an exact protected consent. Existing profile/history handlers stay closed.
  if ((authority.contentTransport === true) !== (contentInbox !== undefined || contentOutbox !== undefined)) throw invalid();
  if (contentInbox !== undefined && (role !== 'recipient' ||
      !exact(contentInbox, ['requireCurrent', 'authorizeData', 'apply']) ||
      ['requireCurrent', 'authorizeData', 'apply'].some(field => typeof contentInbox[field] !== 'function'))) throw invalid();
  if (contentOutbox !== undefined && (role !== 'sender' ||
      !exact(contentOutbox, ['kind', 'keyId', 'requireCurrent', 'capture', 'authorizeData', 'check']) ||
      !isId(contentOutbox.keyId) || typeof contentOutbox.kind !== 'string' ||
      !['consent-vote', 'transfer-offer', 'transfer-page', 'transfer-receipt',
        'text-manifest', 'text-segment', 'text-page',
        'interactive-manifest', 'interactive-page', 'interactive-receipt'].includes(contentOutbox.kind) ||
      ['requireCurrent', 'capture', 'authorizeData', 'check'].some(field => typeof contentOutbox[field] !== 'function'))) throw invalid();
  const temporary = temporaryOwnDeviceStateBinding(context, authority.consentBinding);
  if (context.temporaryRoom && !temporary) throw invalid();
  if (temporary && (sharedPin !== undefined || sharedUnpin !== undefined || presenceChange !== undefined)) throw invalid();
  if (temporary && relationship === undefined && history === undefined && preview === undefined && offer === undefined && interactive === undefined && interactiveCompletion === undefined &&
      authority.nicknameCategoryApproved !== true) throw invalid();
  if (interactiveCompletion !== undefined && (!temporary || !['poll', 'checklist'].includes(authority.category) ||
      !exact(interactiveCompletion, ['peerId', 'episodeId', 'transferId', 'eventId', 'snapshotDigest',
        'requireCurrent', 'authorizeInTransaction', 'check', role === 'sender' ? 'capture' : 'apply']) ||
      ![interactiveCompletion.peerId, interactiveCompletion.episodeId, interactiveCompletion.eventId,
        interactiveCompletion.snapshotDigest].every(isId) || !isOperation(interactiveCompletion.transferId) ||
      interactiveCompletion.peerId === profileId ||
      ['requireCurrent', 'authorizeInTransaction', 'check', role === 'sender' ? 'capture' : 'apply']
        .some(field => typeof interactiveCompletion[field] !== 'function'))) throw invalid();
  if (interactive !== undefined && (!temporary || !['poll', 'checklist'].includes(authority.category) ||
      !exact(interactive, ['peerId', 'episodeId', 'transferId', 'eventId', 'requireCurrent',
        'authorizeInTransaction', 'check', role === 'sender' ? 'capture' : 'apply']) ||
      ![interactive.peerId, interactive.episodeId, interactive.eventId].every(isId) ||
      interactive.peerId === profileId || !isOperation(interactive.transferId) ||
      ['requireCurrent', 'authorizeInTransaction', 'check', role === 'sender' ? 'capture' : 'apply']
        .some(field => typeof interactive[field] !== 'function'))) throw invalid();
  if (temporary && history !== undefined && authority.category !== 'text-history') throw invalid();
  if (offer !== undefined && (!temporary || !['text-history', 'thumbnail', 'poll', 'checklist'].includes(authority.category) ||
      !exact(offer, ['requireCurrent', role === 'sender' ? 'capture' : 'apply', ...(offer?.check ? ['check'] : [])]) ||
      typeof offer.requireCurrent !== 'function' || typeof offer[role === 'sender' ? 'capture' : 'apply'] !== 'function' ||
      (offer.check !== undefined && (role !== 'sender' || typeof offer.check !== 'function')))) throw invalid();
  if (preview !== undefined && (!temporary || authority.category !== 'thumbnail' ||
      !exact(preview, ['peerId', 'episodeId', 'transferId', 'messageId', 'requireCurrent',
        ...(preview?.authorizeInTransaction ? ['authorizeInTransaction'] : [])]) ||
      ![preview.peerId, preview.episodeId, preview.messageId].every(isId) || preview.peerId === profileId ||
      !isOperation(preview.transferId) || typeof preview.requireCurrent !== 'function' ||
      (preview.authorizeInTransaction !== undefined && typeof preview.authorizeInTransaction !== 'function'))) throw invalid();
  const notifyClosure = relationship != null && Object.hasOwn(relationship, 'onRelationshipClosed');
  const discoverRelationship = relationship !== undefined && role === 'recipient' &&
    exact(relationship, ['localRoot', 'requireCurrent', ...(notifyClosure ? ['onRelationshipClosed'] : [])]);
  const closureScope = role === 'sender' && relationship?.closure;
  const closureRoom = closureScope && readTemporaryIncomingRoom(relationship.temporaryRoom);
  const outboundClosure = closureScope && readRelationshipClosure({ peerProfileId: relationship.peerId, ...closureScope });
  if (relationship !== undefined && (!temporary || typeof relationship?.requireCurrent !== 'function' ||
      friendsProfileIdForRoot(relationship.localRoot) !== profileId ||
      (notifyClosure && (!discoverRelationship || typeof relationship.onRelationshipClosed !== 'function')) ||
      (closureScope ? !exact(relationship, ['peerId', 'localRoot', 'requireCurrent', 'closure', 'temporaryRoom']) ||
      !exact(closureScope, ['episodeId', 'action']) || !outboundClosure || outboundClosure.peerProfileId === profileId ||
      !closureRoom || closureRoom.relayId !== context.temporaryRoom.relayId || closureRoom.generationId !== context.temporaryRoom.generationId ||
      authority.temporaryTransport?.preKeyScope?.authorityId !== closureRoom.authorityId : !discoverRelationship &&
      (!exact(relationship, ['peerId', 'localRoot', 'peerRoot', 'requireCurrent', ...(relationship.verifyRoute ? ['verifyRoute'] : [])]) ||
      !isId(relationship.peerId) || relationship.peerId === profileId || friendsProfileIdForRoot(relationship.peerRoot) !== relationship.peerId ||
      (relationship.verifyRoute !== undefined && typeof relationship.verifyRoute !== 'function'))))) throw invalid();
  const relationshipScope = relationship && Object.freeze({ ...relationship });
  // A room permission opens the encrypted channel. Only the current signed
  // roster writer may originate friendship decisions; the peer accepts only
  // that writer's packets. A writer handoff changes the roster checkpoint.
  if (relationshipScope && (!authority.friendshipCategoryApproved ||
      authority.decisionOwnerDeviceId !== context.senderDeviceId)) throw invalid();
  const relationshipPairStore = relationshipScope && new FriendsPairStore({ storage, localProfileId: profileId });
  const presence = presenceChange !== undefined;
  const presenceRequest = presenceChange?.kind === 'request';
  const activity = presenceChange?.kind === 'activity';
  const publisher = presenceChange?.kind === 'publisher';
  const presencePolicy = presenceChange?.policy;
  const notifyActivity = activity && Object.hasOwn(presenceChange, 'onActivityCommitted');
  if (presence && (!exact(presenceChange, ['kind', 'requireCurrent', ...(publisher ? ['profileKey', 'roster'] : ['policy']),
    ...(activity ? ['limits'] : []), ...(notifyActivity ? ['onActivityCommitted'] : [])]) ||
    (notifyActivity && typeof presenceChange.onActivityCommitted !== 'function') ||
    typeof presenceChange.requireCurrent !== 'function' || (!publisher &&
        (!['request', 'confirmation', 'activity'].includes(presenceChange.kind) || !isFriendsOwnPresencePolicy(presencePolicy))))) throw invalid();
  const activityLimits = activity ? presenceChange.limits : null;
  if (activity && (!exact(activityLimits, ['maxAgeMs', 'maxActivityAgeMs', 'maxFutureSkewMs']) ||
      !positive(activityLimits.maxAgeMs) || !positive(activityLimits.maxActivityAgeMs) ||
      !Number.isSafeInteger(activityLimits.maxFutureSkewMs) || activityLimits.maxFutureSkewMs < 0)) throw invalid();
  const limits = activity && Object.freeze({ ...activityLimits });
  const activityState = activity && role === 'recipient' && createFriendsOwnPresenceActivityState({ policy: presencePolicy, storage, ...limits });
  const handoff = publisher && createPresencePublisherHandoff({ context, profileKey: presenceChange.profileKey, roster: presenceChange.roster, clock });
  const presenceGuard = presenceRequest || activity ? presencePolicy?.assertRequestTransportCurrent : presencePolicy?.assertTransportCurrent;
  const pin = sharedPin !== undefined && createOwnSharedPinTransfer({ storage, context, role, deviceId, options: sharedPin });
  const unpin = sharedUnpin !== undefined && createOwnSharedUnpinTransfer({ storage, context, role, deviceId, options: sharedUnpin, clock });
  const groupedArchive = history != null && Object.hasOwn(history, 'permitsGalleryArchive');
  const reviewedHistory = history != null && Object.hasOwn(history, 'reviewedText');
  if (history !== undefined && (!exact(history, ['peerId', 'transferId', 'requireCurrent', ...(history?.episodeId ? ['episodeId'] : []),
    ...(history?.attachment ? ['attachment'] : []),
    ...(groupedArchive ? ['permitsGalleryArchive'] : []), ...(reviewedHistory ? ['reviewedText'] : []),
    ...(history?.authorizeInTransaction ? ['authorizeInTransaction'] : [])]) ||
      !isId(history.peerId) || history.peerId === profileId || !isOperation(history.transferId) ||
      (temporary && (!isId(history.episodeId) || !reviewedHistory || history.attachment)) ||
      typeof history.requireCurrent !== 'function' ||
      (history.authorizeInTransaction !== undefined && typeof history.authorizeInTransaction !== 'function') ||
      (groupedArchive && (!history.attachment || typeof history.permitsGalleryArchive !== 'function')))) throw invalid();
  const requested = history?.attachment;
  if (requested && (!exact(requested, ['direction', 'messageId', ...(role === 'sender' ? ['directory'] : [])]) ||
      !['incoming', 'outgoing'].includes(requested.direction) || !isId(requested.messageId) ||
      (role === 'sender' && (typeof requested.directory !== 'string' || !path.isAbsolute(requested.directory))))) throw invalid();
  const approvedText = reviewedHistory && readFriendsHistoryTextReview(history.reviewedText,
    { sender: role === 'sender', deadline: context.expiresAtMs });
  if (reviewedHistory && (requested || !approvedText)) throw invalid();
  const attachmentScope = requested && Object.freeze({ direction: requested.direction, messageId: requested.messageId,
    ...(groupedArchive && { gallery: true }) });
  const attachmentDirectory = requested?.directory;
  const transferScope = history ?? preview ?? interactive;
  const historyScope = transferScope && Object.freeze({ profileId, senderDeviceId, recipientDeviceId,
    rosterHead: context.rosterHead, route: context.route, routeRevision: context.routeRevision, expiresAtMs: context.expiresAtMs,
    role, peerId: transferScope.peerId, transferId: transferScope.transferId,
    ...(transferScope.episodeId && { episodeId: transferScope.episodeId }),
    ...(preview && { previewMessageId: preview.messageId }),
    ...(interactive && { interactiveEventId: interactive.eventId }),
    ...(attachmentScope && { attachment: attachmentScope }),
    ...(approvedText && { reviewedText: approvedText.review }) });
  const verifyHistory = scope => transferScope.requireCurrent(scope) === true &&
    (!groupedArchive || history.permitsGalleryArchive(scope) === true);
  const local = { profileId, deviceId };
  const legacyBaseKey = unpin ? unpin.key : pin ? pin.key : [profileId, senderDeviceId, recipientDeviceId, ...(historyScope ? [historyScope.peerId, historyScope.transferId] : []),
    ...(interactiveCompletion ? [interactiveCompletion.peerId, interactiveCompletion.episodeId,
      interactiveCompletion.transferId, interactiveCompletion.eventId, 'completion'] : []),
    ...(historyScope?.episodeId ? [historyScope.episodeId] : []),
    ...(preview ? [preview.messageId, 'preview'] : []),
    ...(interactive ? [interactive.eventId, 'interactive'] : []),
    ...(attachmentScope ? [attachmentScope.direction, attachmentScope.messageId] : []),
    ...(groupedArchive ? ['gallery'] : []), ...(temporary ? [temporary] : [])].join('.');
  // The added episode/category terms can exceed the protected writer's 400-byte
  // state-key limit. Keep legacy keys stable and hash only new scoped transfers.
  const baseKey = interactiveCompletion ? digest(signatureFrame('pawtalk-own-interactive-completion-key-v1', legacyBaseKey))
    : contentOutbox ? digest(signatureFrame('pawtalk-own-content-outbox-key-v1', legacyBaseKey, contentOutbox.keyId))
    : offer ? digest(signatureFrame('pawtalk-own-device-offer-state-v1', legacyBaseKey, authority.consentBinding)) : historyScope?.episodeId
    ? digest(signatureFrame('pawtalk-own-device-scoped-state-key-v1', legacyBaseKey)) : legacyBaseKey;
  const closureBinding = ({ peerProfileId, episodeId, action }) =>
    digest(signatureFrame('pawtalk-friends-own-relationship-closure-v1', contextDigest(context), peerProfileId, episodeId, action));
  const key = outboundClosure ? `${baseKey}.${closureBinding(outboundClosure)}`
    : relationshipScope?.peerId ? `${baseKey}.${relationshipScope.peerId}` : baseKey;
  const outbox = contentOutbox ? 'own-content-purpose-outbox' : interactiveCompletion ? 'own-interactive-ack-outbox' : interactive ? 'own-interactive-author-outbox' : offer ? 'own-device-offer-outbox' : outboundClosure ? 'own-device-closure-outbox' : relationshipScope ? 'own-device-relationship-outbox'
    : presence ? `own-presence-${presenceChange.kind}-outbox`
    : unpin ? 'own-device-unpin-outbox' : pin ? 'own-device-pin-outbox' : attachmentScope ? 'own-device-history-file-outbox' : historyScope ? 'own-device-history-outbox' : sent;
  const relationshipInbox = 'own-device-relationship-inbox';
  const inbox = contentInbox ? 'own-content-purpose-inbox' : interactiveCompletion ? 'own-interactive-ack-inbox' : interactive ? 'own-interactive-author-inbox' : offer ? 'own-device-offer-inbox' : discoverRelationship ? 'own-device-relationship-seen' : relationshipScope ? relationshipInbox : presence ? `own-presence-${presenceChange.kind}-inbox`
    : unpin ? 'own-device-unpin-inbox' : pin ? 'own-device-pin-inbox' : attachmentScope ? 'own-device-history-file-inbox' : historyScope ? 'own-device-history-inbox' : received;
  const receivedRow = row => {
    const saved = readReceived(row, historyScope, pin, presence, relationshipScope, unpin, offer, interactive, interactiveCompletion, contentInbox);
    if (!matchesApprovedText(saved.historyDigest, saved.historyExpiresAtMs) ||
        saved.reviewedRowCount !== approvedText?.review?.rowCount) throw new ScopeLost();
    return saved;
  };
  const relationshipBinding = peerId => digest(signatureFrame('pawtalk-friends-own-relationship-v1', contextDigest(context), peerId));
  const binding = contentInbox || contentOutbox ? digest(signatureFrame('pawtalk-own-content-inbox-v1', contextDigest(context)))
    : interactiveCompletion ? digest(signatureFrame('pawtalk-own-interactive-completion-v1', contextDigest(context),
    authority.consentBinding, interactiveCompletion.peerId, interactiveCompletion.episodeId,
    interactiveCompletion.transferId, interactiveCompletion.eventId, interactiveCompletion.snapshotDigest))
    : interactive ? digest(signatureFrame('pawtalk-own-interactive-author-v1', contextDigest(context),
    authority.consentBinding, interactive.peerId, interactive.episodeId, interactive.transferId, interactive.eventId))
    : offer ? digest(signatureFrame('pawtalk-own-history-offer-v1', contextDigest(context), authority.consentBinding))
    : discoverRelationship ? digest(signatureFrame('pawtalk-friends-own-relationship-seen-v1', contextDigest(context)))
    : outboundClosure ? closureBinding(outboundClosure) : relationshipScope ? relationshipBinding(relationshipScope.peerId)
    : historyScope?.episodeId ? digest(signatureFrame('pawtalk-friends-own-history-episode-v1', contextDigest(context),
      authority.consentBinding, historyScope.peerId, historyScope.episodeId, historyScope.transferId,
      preview?.messageId ?? interactive?.eventId ?? 'text'))
    : presence ? digest(signatureFrame('pawtalk-friends-own-presence-queue-v1', contextDigest(context),
    presenceChange.kind, publisher ? '' : ownPresenceAuthorizationDigest(presencePolicy.authorization)))
    : unpin ? digest(signatureFrame('pawtalk-friends-own-unpin-binding-v1', contextDigest(context), unpin.approvalDigest)) : contextDigest(context);
  const sentRow = row => {
    const saved = readSent(row, publisher, activity, historyScope);
    if (!matchesApprovedText(saved.bodyDigest, saved.expiresAtMs) ||
        saved.reviewedRowCount !== approvedText?.review?.rowCount) throw new ScopeLost();
    return saved;
  };
  let last = 0;

  function observeExpiry(time, deadline, onExpiry) {
    if (positive(time) && time >= last && time >= deadline) onExpiry(time);
  }

  function current(deadline = context.expiresAtMs, onExpiry) {
    const time = clock();
    if (onExpiry) observeExpiry(time, deadline, onExpiry);
    if (!positive(time) || time < last || time >= deadline || authority.current() !== true ||
        (historyScope && verifyHistory(historyScope) !== true) || (approvedText && time >= approvedText.review.expiresAtMs) ||
        (offer && offer.requireCurrent() !== true) ||
        (contentInbox && contentInbox.requireCurrent() !== true) ||
        (contentOutbox && contentOutbox.requireCurrent() !== true) ||
        (interactiveCompletion && interactiveCompletion.requireCurrent() !== true) || (pin && !pin.current()) ||
        (relationshipScope && relationshipScope.requireCurrent() !== true) || (unpin && unpin.current() !== true)) throw new ScopeLost();
    if (publisher && presenceChange.requireCurrent() !== true) throw new ScopeLost();
    if (presence && !publisher) {
      try {
        presenceGuard(capability, role, presenceChange.requireCurrent, deadline);
      } catch (error) {
        if (error?.code === 'DM_OWN_PRESENCE_POLICY_SCOPE_LOST') throw new ScopeLost();
        throw error;
      }
    }
    last = time;
    return time;
  }

  function address(envelopeId) {
    return Object.freeze({ senderProfileId: profileId, senderDeviceId, recipientProfileId: profileId, recipientDeviceId, envelopeId });
  }

  function referenceFor(row) {
    return Object.freeze({ address: address(row.envelopeId), expiresAtMs: row.expiresAtMs, routeRevision: context.routeRevision });
  }

  function readReference(value) {
    if (!exact(value, ['address', 'expiresAtMs', 'routeRevision']) || !isId(value.address?.envelopeId) ||
        !positive(value.expiresAtMs) || value.expiresAtMs > context.expiresAtMs ||
        value.routeRevision !== context.routeRevision) return null;
    const expected = address(value.address.envelopeId);
    return exact(value.address, Object.keys(expected)) && Object.keys(expected).every(field => expected[field] === value.address[field])
      ? referenceFor({ envelopeId: expected.envelopeId, expiresAtMs: value.expiresAtMs }) : null;
  }

  function writer(source, deadline, work, onExpiry, requireOfferFence = false) {
    if (onExpiry) observeExpiry(clock(), deadline, onExpiry);
    return authority.withCurrent(() => {
      let held;
      return source.transaction(async tx => {
        const observedAt = current(deadline, onExpiry);
        if (!await permitsEstablishedOwnDeviceSync(tx, context, authority.publicKey, authority.consentBinding)) throw new ScopeLost();
        if (historyScope && transferScope.authorizeInTransaction &&
            await transferScope.authorizeInTransaction(tx, historyScope) !== true) throw new ScopeLost();
        if (contentOutbox && contentOutbox.kind !== 'consent-vote' &&
            await contentOutbox.authorizeData(tx) !== true) throw new ScopeLost();
        if (interactiveCompletion && await interactiveCompletion.authorizeInTransaction(tx) !== true) throw new ScopeLost();
        if (pin && !await pin.permits(tx, observedAt)) throw new ScopeLost();
        if (unpin && !await unpin.permits(tx, observedAt)) throw new ScopeLost();
        held = tx;
        return work(tx);
      }, () => {
        current(deadline, onExpiry);
        if (unpin && !unpin.check(held)) throw new ScopeLost();
        if (interactive && interactive.check(held) !== true) throw new ScopeLost();
        if (requireOfferFence && (offer ?? contentOutbox).check(held) !== true) throw new ScopeLost();
        if (interactiveCompletion && interactiveCompletion.check(held) !== true) throw new ScopeLost();
      });
    });
  }

  async function crypto(tx) {
    const registrationId = await readDMLocalSignalRegistration(tx, local);
    return createDMSignalBinding({ api, local: { ...local, registrationId },
      peer: { profileId, deviceId: authority.peerDeviceId, publicKey: authority.publicKey } })(ownDeviceSignalState(tx, context, authority.consentBinding));
  }

  const delivery = storage.delivery(tx => {
    let binding;
    function bound() { return binding ??= crypto(tx); }
    return {
      async encryptMessage(target, plaintext) {
        return (await bound()).encryptMessage(target, plaintext, { requireWhisper: true });
      },
      async decryptMessage(target, ciphertext) {
        return (await bound()).decryptMessage(target, ciphertext);
      },
    };
  });

  function historyPacket(envelopeId, expiresAtMs, revision, pageCount, snapshotDigest, rows) {
    if (!positive(revision) || !positive(pageCount) || revision > pageCount ||
        pageCount > (interactive ? maxInteractivePages : maxHistoryPages) || !isId(snapshotDigest)) throw invalid();
    const { transferId, peerId } = historyScope;
    if (interactive) return { version: 1, kind: 'own-interactive-author-page', binding, envelopeId, expiresAtMs,
      revision, pageCount, snapshotDigest, transferId, peerId, episodeId: interactive.episodeId,
      eventId: interactive.eventId, chunk: decodeArchiveChunk(rows) };
    if (preview) return ownPreviewPage({ binding, envelopeId, expiresAtMs, revision, pageCount,
      snapshotDigest, transferId, peerId, episodeId: preview.episodeId }, rows);
    if (!attachmentScope) {
      return friendsHistoryTextPacket({ binding, envelopeId, expiresAtMs, revision, pageCount, snapshotDigest, transferId, peerId }, rows);
    }
    const chunk = decodeArchiveChunk(rows);
    if (revision < pageCount && chunk.length !== chunkLength) throw invalid();
    return { version: 2, kind: 'own-history-attachment', binding, envelopeId, expiresAtMs,
      revision, pageCount, snapshotDigest, transferId, peerId, ...attachmentScope, chunk };
  }

  function matchesApprovedText(snapshotDigest, expiresAtMs) {
    return !approvedText || (snapshotDigest === approvedText.review.snapshotDigest && expiresAtMs === approvedText.review.expiresAtMs);
  }

  function readHistoryBody(bytes, envelopeId, expiresAtMs) {
    if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > maxHistoryPlaintextBytes) throw invalid();
    const parsed = JSON.parse(bytes.toString('utf8'));
    const expected = historyPacket(envelopeId, expiresAtMs, parsed?.revision, parsed?.pageCount, parsed?.snapshotDigest,
      interactive || attachmentScope ? parsed?.chunk : preview ? parsed?.fragment : parsed?.rows);
    if (!matchesApprovedText(expected.snapshotDigest, expiresAtMs) ||
        (approvedText && (expected.pageCount > approvedText.review.rowCount || expected.rows.length > approvedText.review.rowCount))) throw invalid();
    const canonical = Buffer.from(JSON.stringify(expected));
    try {
      if (!canonical.equals(bytes)) throw invalid();
      return expected;
    } finally {
      canonical.fill(0);
    }
  }

  async function readHistorySelection(tx, previous) {
    if (attachmentScope || preview) return null;
    return readState(tx, historySelection, key, row => {
      if (!previous || !exact(row, ['version', 'binding', 'expiresAtMs', 'snapshotDigest', 'keys']) || row.version !== 1 ||
          row.binding !== binding || row.binding !== previous.binding || row.expiresAtMs !== previous.expiresAtMs ||
          row.snapshotDigest !== previous.bodyDigest || !isFriendsHistoryTransferSelection(row.keys) ||
          row.keys.length > maxReviewedHistoryRows) throw invalid();
      return row;
    }, maxHistorySelectionBytes);
  }

  async function captureHistory(tx, deadline, previous) {
    const live = () => current(deadline);
    if (interactive) {
      const record = await interactive.capture(tx, deadline);
      if (!record) return null;
      const encoded = Buffer.from(JSON.stringify(record));
      try {
        const serialized = encoded.toString('base64url');
        const pages = [];
        for (let offset = 0; offset < serialized.length; offset += chunkLength) pages.push(serialized.slice(offset, offset + chunkLength));
        if (!pages.length || pages.length > maxInteractivePages) throw new HistoryTooLarge();
        return { pages, snapshotDigest: digest(encoded) };
      } finally { encoded.fill(0); }
    }
    if (preview) {
      const record = await captureVerifiedOwnPreviewTransfer(tx, { profileId, peerId: preview.peerId,
        episodeId: preview.episodeId, messageId: preview.messageId, deviceId, requireCurrent: () => Boolean(live()) });
      if (!record) return null;
      const pages = splitOwnPreviewTransfer(record, deadline);
      return { pages: pages.fragments, snapshotDigest: pages.snapshotDigest };
    }
    if (attachmentScope) {
      const attachment = await captureArchivedFriendsAttachment(tx, { profileId, peerId: historyScope.peerId, ...attachmentScope },
        attachmentDirectory, live(), () => Boolean(live()));
      if (attachment?.status === 'too-large') throw new HistoryTooLarge();
      if (attachment?.status !== 'captured' || Boolean(attachment.attachment.group) !== groupedArchive) return null;
      const encoded = Buffer.from(JSON.stringify(attachment.attachment));
      try {
        const serialized = encoded.toString('base64url');
        const pages = [];
        for (let offset = 0; offset < serialized.length; offset += chunkLength) pages.push(serialized.slice(offset, offset + chunkLength));
        if (pages.length > maxHistoryPages) throw new HistoryTooLarge();
        return { pages, snapshotDigest: digest(encoded) };
      } finally {
        encoded.fill(0);
      }
    }
    // Keep references only. Re-read the selected rows under current authority
    // on every handoff so deletion or edits cannot publish a stale snapshot.
    const selection = await readHistorySelection(tx, previous);
    if (approvedText && previous && (!selection || selection.keys.length !== approvedText.selectedKeys.length ||
        selection.keys.some((key, index) => key !== approvedText.selectedKeys[index]))) return null;
    const snapshot = await captureFriendsHistoryTransferTextFromTransaction(tx,
      { profileId, peerId: historyScope.peerId }, live(), live, selection?.keys ?? approvedText?.selectedKeys);
    if (snapshot.status === 'too-large') throw new HistoryTooLarge();
    if (snapshot.status !== 'captured' || !snapshot.rows.length) return null;
    const snapshotDigest = friendsHistoryTextSnapshotDigest(snapshot.rows);
    if (!matchesApprovedText(snapshotDigest, deadline) || (approvedText && snapshot.rows.length !== approvedText.review.rowCount)) return null;
    const pages = splitFriendsHistoryTextPages(snapshot.rows, deadline);
    if (!pages) throw new HistoryTooLarge();
    return { pages, snapshotDigest, ...(!selection && {
      selection: { version: 1, binding, expiresAtMs: deadline, snapshotDigest,
        keys: snapshot.rows.map(row => row.direction + '.' + row.messageId) },
    }) };
  }

  async function saveHistoryPage(tx, previous, body) {
    if (body.revision !== (previous?.revision ?? 0) + 1 ||
        (previous && (previous.binding !== binding || previous.pageCount !== body.pageCount || previous.historyDigest !== body.snapshotDigest ||
          previous.historyExpiresAtMs !== body.expiresAtMs))) {
      throw invalid();
    }
    const pageKey = revision => key + '.' + revision;
    const readPage = interactive || attachmentScope || preview ? decodeArchiveChunk : readFriendsHistoryTransferRows;
    const payload = interactive || attachmentScope ? body.chunk : preview ? body.fragment : body.rows;
    if (body.revision < body.pageCount) {
      if (await readState(tx, historyPages, pageKey(body.revision), readPage) !== null) throw invalid();
      await writeState(tx, historyPages, pageKey(body.revision), payload);
      return 'page-staged';
    }
    const pages = [];
    for (let revision = 1; revision < body.revision; revision++) {
      const rows = await readState(tx, historyPages, pageKey(revision), readPage);
      if (!rows) throw invalid();
      pages.push(rows);
    }
    pages.push(payload);
    if (interactive) {
      const serialized = pages.join('');
      const encoded = Buffer.from(serialized, 'base64url');
      try {
        if (encoded.toString('base64url') !== serialized || digest(encoded) !== body.snapshotDigest) throw invalid();
        const parsed = JSON.parse(encoded.toString('utf8'));
        const canonical = Buffer.from(JSON.stringify(parsed));
        try { if (!encoded.equals(canonical)) throw invalid(); }
        finally { canonical.fill(0); }
        const result = await interactive.apply(tx, parsed, body.expiresAtMs);
        if (!['applied', 'duplicate', 'history-conflict', 'deleted'].includes(result)) throw invalid();
        for (let revision = 1; revision < body.revision; revision++) await tx.removeState(historyPages, pageKey(revision));
        return result;
      } finally { encoded.fill(0); }
    }
    if (preview) {
      const chunks = pages.map(fragment => Buffer.from(fragment, 'base64url'));
      const encoded = Buffer.concat(chunks);
      try {
        if (encoded.length > maxHistoryPages * 640 || digest(encoded) !== body.snapshotDigest) throw invalid();
        const record = readOwnPreviewTransfer(JSON.parse(encoded.toString('utf8')),
          { profileId, peerId: preview.peerId, episodeId: preview.episodeId, direction: 'incoming', messageId: preview.messageId });
        const canonical = Buffer.from(JSON.stringify(record));
        try { if (!encoded.equals(canonical)) throw invalid(); }
        finally { canonical.fill(0); }
        await tx.importFriendsHistoryPreview({ profileId, peerId: preview.peerId, episodeId: preview.episodeId,
          direction: 'incoming', messageId: preview.messageId, transfer: record,
          requireCurrent: () => Boolean(current(body.expiresAtMs)) });
        for (let revision = 1; revision < body.revision; revision++) await tx.removeState(historyPages, pageKey(revision));
        return 'applied';
      } finally { encoded.fill(0); for (const chunk of chunks) chunk.fill(0); }
    }
    if (attachmentScope) {
      const serialized = pages.join('');
      const encoded = Buffer.from(serialized, 'base64url');
      try {
        if (encoded.toString('base64url') !== serialized || digest(encoded) !== body.snapshotDigest) throw invalid();
        const scope = { profileId, peerId: historyScope.peerId, ...attachmentScope };
        const attachment = readArchivedFriendsAttachment(scope, JSON.parse(encoded.toString('utf8')));
        if (Boolean(attachment.group) !== groupedArchive) throw invalid();
        const canonical = Buffer.from(JSON.stringify(attachment));
        try {
          if (!encoded.equals(canonical)) throw invalid();
        } finally {
          canonical.fill(0);
        }
        await tx.importFriendsHistoryAttachment({ ...scope, attachment, requireCurrent: () => Boolean(current(body.expiresAtMs)) });
        for (let revision = 1; revision < body.revision; revision++) await tx.removeState(historyPages, pageKey(revision));
        return 'applied';
      } finally {
        encoded.fill(0);
      }
    }
    const all = pages.flat();
    if (new Set(all.map(item => item.direction + '.' + item.messageId)).size !== all.length ||
        friendsHistoryTextSnapshotDigest(all) !== body.snapshotDigest || !matchesApprovedText(body.snapshotDigest, body.expiresAtMs) ||
        (approvedText && all.length !== approvedText.review.rowCount)) throw invalid();
    for (const [index, rows] of pages.entries()) {
      await tx.importFriendsHistoryText({ profileId, peerId: historyScope.peerId, rows });
      if (index + 1 < body.revision) await tx.removeState(historyPages, pageKey(index + 1));
    }
    return 'applied';
  }

  async function readOutbox(tx, markExpired) {
    const row = await readState(tx, outbox, key, sentRow);
    if (!activity || !row || row.clockFloorAtMs >= row.expiresAtMs) return row;
    const at = current();
    if (row.expiresAtMs > at) return row;
    markExpired(row, at);
    const retired = { ...row, clockFloorAtMs: at };
    await writeState(tx, outbox, key, retired);
    return retired;
  }

  async function rememberOutboxExpiry(row, observedAt) {
    if (!positive(observedAt) || observedAt < (row?.expiresAtMs ?? context.expiresAtMs)) return;
    // This local write only retires the exact bound row. The route itself may
    // already have expired, so transport authority cannot guard this write.
    await storage.transaction(async tx => {
      const saved = await readState(tx, outbox, key, sentRow);
      if (saved?.binding !== binding || observedAt < saved.expiresAtMs || saved.clockFloorAtMs >= saved.expiresAtMs ||
          (row && (saved.envelopeId !== row.envelopeId || saved.revision !== row.revision || saved.expiresAtMs !== row.expiresAtMs))) return;
      await writeState(tx, outbox, key, { ...saved, clockFloorAtMs: observedAt });
    }).catch(() => {});
  }

  async function stage(operationId, expectedRevision, expiresAtMs, prepare) {
    if (role !== 'sender' || !isOperation(operationId) || (!presence &&
        (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0 || !positive(expectedRevision + 1))) ||
        !positive(expiresAtMs) || expiresAtMs > context.expiresAtMs) return unavailable;
    let previous;
    let observedExpiry = 0;
    const noteExpiry = activity ? at => { observedExpiry = Math.max(observedExpiry, at); } : undefined;
    try {
      return await writer(delivery, expiresAtMs, async tx => {
        previous = await readOutbox(tx, (row, at) => {
          previous = row;
          noteExpiry(at);
        });
        if (activity && previous?.clockFloorAtMs > current(expiresAtMs)) return unavailable;
        const retrying = previous?.operationId === operationId && (!presence || previous.expiresAtMs > current(expiresAtMs));
        const revisionFloor = presence
          ? retrying ? previous.revision - 1 : previous?.revision ?? 0 : expectedRevision;
        if (!positive(revisionFloor + 1)) return unavailable;
        const snap = await prepare(tx, previous);
        if (snap === null) return unavailable;
        const bodyDigest = presence || relationshipScope || unpin || offer || interactiveCompletion || contentOutbox ? digest(JSON.stringify(snap))
          : pin ? snap.eventId : historyScope ? snap.snapshotDigest : digest(snap);
        if (retrying) {
          return previous.revision === revisionFloor + 1 && previous.binding === binding && previous.expiresAtMs === expiresAtMs &&
            previous.bodyDigest === bodyDigest ? { status: 'already-staged', revision: previous.revision } : unavailable;
        }
        if ((previous?.revision ?? 0) !== revisionFloor ||
            (previous?.binding === binding && !previous.accepted && previous.expiresAtMs > current(expiresAtMs))) return unavailable;
        if (historyScope && previous && (previous.binding !== binding || !previous.accepted || previous.expiresAtMs !== expiresAtMs ||
            previous.bodyDigest !== bodyDigest)) return unavailable;
        if (historyScope && expectedRevision === snap.pages.length) return { status: 'complete', revision: expectedRevision };
        const envelopeId = randomBytes(32).toString('hex');
        const revision = revisionFloor + 1;
        const plaintext = publisher ? Buffer.from(JSON.stringify(handoff.body(binding, envelopeId, expiresAtMs, snap)))
          : activity ? encodeOwnPresenceActivityEnvelope(context, presencePolicy.authorization,
            referenceFor({ envelopeId, expiresAtMs }), { ...snap, sequence: revision })
          : presence ? (presenceRequest ? encodeOwnPresenceRequestEnvelope : encodeOwnPresenceConfirmation)(
          context, presencePolicy.authorization, referenceFor({ envelopeId, expiresAtMs }), snap)
          : Buffer.from(JSON.stringify(contentOutbox ? contentPacket(binding, envelopeId, expiresAtMs,
            contentOutbox.kind, snap)
          : interactiveCompletion ? completionPacket(binding, envelopeId, expiresAtMs,
            revision, { peerId: interactiveCompletion.peerId, episodeId: interactiveCompletion.episodeId,
              transferId: interactiveCompletion.transferId, eventId: interactiveCompletion.eventId,
              snapshotDigest: interactiveCompletion.snapshotDigest })
          : offer ? offerPacket(binding, envelopeId, expiresAtMs, revision, snap)
          : outboundClosure ? closureBody(envelopeId, expiresAtMs, revision, snap)
          : relationshipScope ? relationshipBody(envelopeId, expiresAtMs, revision, snap)
          : unpin ? unpin.encode(binding, envelopeId, expiresAtMs, snap)
          : pin ? pin.body(binding, envelopeId, expiresAtMs, snap)
          : historyScope ? historyPacket(envelopeId, expiresAtMs, revision, snap.pages.length,
          bodyDigest, snap.pages[revision - 1])
          : packetBody(binding, envelopeId, expiresAtMs, revision, snap)));
        try {
          if (historyScope && plaintext.length > maxHistoryPlaintextBytes) throw new HistoryTooLarge();
          const packet = await tx.encryptMessage(address(envelopeId), plaintext);
          if (!Buffer.isBuffer(packet) || !packet.length) throw invalid();
          if (packet.length > maxPacketBytes) {
            if (historyScope) throw new HistoryTooLarge();
            throw invalid();
          }
          if (historyScope && snap.selection) {
            await writeState(tx, historySelection, key, snap.selection, maxHistorySelectionBytes);
          }
          if (unpin) await unpin.staged(tx, { envelopeId, ciphertextDigest: digest(packet), expiresAtMs });
          await writeState(tx, outbox, key, { version: 1, binding, operationId, envelopeId, expiresAtMs, revision, bodyDigest,
            ciphertext: packet.toString('base64'), accepted: false, ...(publisher && { page: snap.page, chainDigest: snap.chainDigest }),
            ...(approvedText && { reviewedRowCount: approvedText.review.rowCount }),
            ...(activity && { activityPolicyRevision: snap.policyRevision, activityObservedAtMs: snap.observedAtMs,
              activitySharesTimestamp: Object.hasOwn(snap, 'lastActivityAtMs') }),
            ...(activity && previous?.clockFloorAtMs && { clockFloorAtMs: previous.clockFloorAtMs }) });
          return { status: 'staged', revision };
        } finally {
          plaintext.fill(0);
        }
      }, noteExpiry, Boolean(offer?.check || contentOutbox?.check)) ?? unavailable;
    } catch (error) {
      if (error instanceof ScopeLost) return unavailable;
      if (error instanceof HistoryTooLarge) return { status: 'too-large' };
      throw error;
    } finally {
      if (activity) await rememberOutboxExpiry(previous, observedExpiry);
    }
  }

  async function stageNickname({ operationId, expectedRevision, nickname, expiresAtMs } = {}) {
    return stage(operationId, expectedRevision, expiresAtMs, () => normalizeNickname(nickname));
  }

  async function stageOffer({ operationId, expectedRevision, expiresAtMs } = {}) {
    return stage(operationId, expectedRevision, expiresAtMs, tx => offer.capture(tx, expiresAtMs, expectedRevision + 1));
  }

  async function stageContentPacket({ operationId, expectedRevision, expiresAtMs } = {}) {
    return stage(operationId, expectedRevision, expiresAtMs,
      tx => contentOutbox.capture(tx, expiresAtMs, expectedRevision + 1));
  }

  async function readOfferProgress() {
    if (role !== 'sender') return unavailable;
    try {
      return await writer(storage, context.expiresAtMs, async tx => {
        const row = await readState(tx, outbox, key, sentRow);
        return row?.binding === binding ? { status: 'progress', revision: row.revision,
          accepted: row.accepted, bodyDigest: row.bodyDigest, expiresAtMs: row.expiresAtMs } :
          { status: 'progress', revision: 0, accepted: true, bodyDigest: null, expiresAtMs: null };
      }) ?? unavailable;
    } catch (error) { if (error instanceof ScopeLost) return unavailable; throw error; }
  }

  async function retireAcceptedContentInTransaction(tx, operationId) {
    if (!contentOutbox || role !== 'sender' || !isOperation(operationId)) return false;
    const row = await readState(tx, outbox, key, sentRow);
    if (!row || row.binding !== binding || row.operationId !== operationId ||
        row.revision !== 1 || row.accepted !== true) return false;
    await tx.removeState(outbox, key);
    return true;
  }

  async function discardExpiredContentInTransaction(tx, operationId, nowMs) {
    if (!contentOutbox || role !== 'sender' || !isOperation(operationId) ||
        !Number.isSafeInteger(nowMs) || nowMs <= 0) return false;
    const row = await readState(tx, outbox, key, sentRow);
    if (!row || row.binding !== binding || row.operationId !== operationId ||
        row.accepted !== false || row.expiresAtMs > nowMs) return false;
    await tx.removeState(outbox, key);
    return true;
  }

  async function stageCompletion({ operationId, expectedRevision, expiresAtMs } = {}) {
    if (!interactiveCompletion || role !== 'sender') return unavailable;
    return stage(operationId, expectedRevision, expiresAtMs, tx => interactiveCompletion.capture(tx, expiresAtMs));
  }

  async function readCompletionProgress() {
    if (!interactiveCompletion || role !== 'sender') return unavailable;
    try {
      return await writer(storage, context.expiresAtMs, async tx => {
        const row = await readState(tx, outbox, key, sentRow);
        return row?.binding === binding ? { status: 'progress', revision: row.revision,
          accepted: row.accepted, expiresAtMs: row.expiresAtMs } :
          { status: 'progress', revision: 0, accepted: true, expiresAtMs: null };
      }) ?? unavailable;
    } catch (error) { if (error instanceof ScopeLost) return unavailable; throw error; }
  }

  async function readCompletedInteractiveInTransaction(tx) {
    if (!interactive || role !== 'recipient') return null;
    current();
    const row = await readState(tx, inbox, key, receivedRow);
    return row?.binding === binding && row.revision === row.pageCount && row.importComplete === true
      ? Object.freeze({ peerId: interactive.peerId, episodeId: interactive.episodeId,
        transferId: interactive.transferId, eventId: interactive.eventId,
        snapshotDigest: row.historyDigest }) : null;
  }

  function relationshipBody(envelopeId, expiresAtMs, revision, evidence, proofBinding = binding) {
    return { version: 1, kind: 'own-relationship-evidence', binding: proofBinding, envelopeId, expiresAtMs, revision, evidence };
  }

  function closureBody(envelopeId, expiresAtMs, revision, closure, proofBinding = binding) {
    return { version: 1, kind: 'own-relationship-closure', binding: proofBinding, envelopeId, expiresAtMs, revision, closure };
  }

  async function captureClosure(tx, packetExpiresAtMs) {
    const nowMs = current(packetExpiresAtMs);
    const entries = await listOutboundFriendsClosuresFromTransaction(tx, { localProfileId: profileId, temporaryRoom: closureRoom, nowMs });
    const entry = entries.find(candidate => candidate.peerProfileId === outboundClosure.peerProfileId &&
      candidate.episodeId === outboundClosure.episodeId && candidate.action === outboundClosure.action);
    return entry?.expiresAtMs >= packetExpiresAtMs ? outboundClosure : null;
  }

  function stageClosure({ operationId, expectedRevision, expiresAtMs } = {}) {
    return stage(operationId, expectedRevision, expiresAtMs, tx => captureClosure(tx, expiresAtMs));
  }

  async function planClosure({ expiresAtMs } = {}) {
    if (!positive(expiresAtMs) || expiresAtMs > context.expiresAtMs) return unavailable;
    try {
      return await writer(storage, expiresAtMs, async tx => {
        const previous = await readState(tx, outbox, key, sentRow);
        const at = current(expiresAtMs);
        if (previous && previous.expiresAtMs > at) {
          if (!await captureClosure(tx, previous.expiresAtMs)) return unavailable;
          return { status: previous.accepted ? 'settled' : 'queued' };
        }
        if (!await captureClosure(tx, expiresAtMs)) return unavailable;
        const expectedRevision = previous?.revision ?? 0;
        const operationId = digest(signatureFrame('pawtalk-friends-own-closure-send-v1', binding, String(expectedRevision + 1))).slice(0, 32);
        return { status: 'stage', operationId, expectedRevision, expiresAtMs };
      }) ?? unavailable;
    } catch (error) { if (error instanceof ScopeLost) return unavailable; throw error; }
  }

  async function captureRelationship(tx) {
    const { peerId, peerRoot } = relationshipScope;
    if (relationshipScope.verifyRoute && !await relationshipScope.verifyRoute(tx)) return null;
    const pair = await relationshipPairStore.readPairFromTransaction(tx, profileId, peerId);
    const evidence = pair?.peerRoot === peerRoot ? await readFriendsRelationshipEvidenceFromTransaction(tx, {
      localProfileId: profileId, peerProfileId: peerId, pair: pair.pair, nowMs: current(),
    }) : null;
    if (evidence?.requests.length !== 2) return evidence;
    // Both opposing signed requests already establish the crossed episode.
    // Omitting redundant acceptances fits the existing Signal packet budget.
    return { episodeId: evidence.episodeId, requests: evidence.requests.map(({ request }) => ({ request })) };
  }

  async function stageRelationship({ operationId, expectedRevision, expiresAtMs, expectedEpisodeId } = {}) {
    return stage(operationId, expectedRevision, expiresAtMs, async tx => {
      const evidence = await captureRelationship(tx);
      return expectedEpisodeId === undefined || evidence?.episodeId === expectedEpisodeId ? evidence : null;
    });
  }

  async function planRelationship({ expiresAtMs } = {}) {
    if (role !== 'sender' || !positive(expiresAtMs) || expiresAtMs > context.expiresAtMs) return unavailable;
    try {
      return await writer(storage, expiresAtMs, async tx => {
        const evidence = await captureRelationship(tx);
        if (!evidence) return unavailable;
        const expectedEpisodeId = evidence.episodeId;
        const operationId = digest(signatureFrame('pawtalk-friends-own-relationship-send-v1', binding, expectedEpisodeId)).slice(0, 32);
        const previous = await readState(tx, outbox, key, sentRow);
        const at = current(expiresAtMs);
        if (previous?.operationId === operationId) {
          return { status: previous.accepted || previous.expiresAtMs <= at ? 'settled' : 'queued' };
        }
        if (previous && !previous.accepted && previous.expiresAtMs > at) return unavailable;
        return { status: 'stage', operationId, expectedRevision: previous?.revision ?? 0, expectedEpisodeId, expiresAtMs };
      }) ?? unavailable;
    } catch (error) { if (error instanceof ScopeLost) return unavailable; throw error; }
  }

  async function receiveRelationship(tx, plaintext, envelopeId, expiresAtMs, previous, packetDigest, recent) {
    const { localRoot } = relationshipScope;
    const parsed = JSON.parse(plaintext.toString('utf8'));
    if (parsed?.kind === 'own-relationship-closure') {
      const closure = discoverRelationship && readRelationshipClosure(parsed.closure);
      if (!closure || closure.peerProfileId === profileId || !positive(parsed.revision)) throw invalid();
      const canonical = Buffer.from(JSON.stringify(closureBody(envelopeId, expiresAtMs, parsed.revision, closure, closureBinding(closure))));
      try { if (!plaintext.equals(canonical)) throw invalid(); }
      finally { canonical.fill(0); }
      const nowMs = current(expiresAtMs);
      const { peerProfileId } = closure;
      const result = await applyFriendsClosureFromTransaction(tx, { storage, localProfileId: profileId, closure, nowMs,
        async onClosing() {
          await queueFriendsConsentRevocationsFromTransaction(tx, { localProfileId: profileId, peerProfileId, nowMs });
          await clearFriendsRelationshipProofFromTransaction(tx, { localProfileId: profileId, peerProfileId });
        } });
      if (!['applied', 'tombstoned', 'duplicate'].includes(result.status)) throw invalid();
      const saved = { binding, envelopeId, expiresAtMs, digest: packetDigest };
      await writeState(tx, inbox, key, { version: 5, revision: 1, binding, relationshipDigest: digest(JSON.stringify(closure)), seen: [...recent, saved] });
      return { saved, status: result.status, ...(result.status === 'applied' && { closedPeerId: peerProfileId }) };
    }
    if (!positive(parsed?.revision) || !exact(parsed.evidence, ['episodeId', 'requests'])) throw invalid();
    const peer = discoverRelationship ? discoveredRelationshipPeer(parsed.evidence, profileId)
      : { id: relationshipScope.peerId, root: relationshipScope.peerRoot };
    const proofBinding = relationshipBinding(peer.id);
    const canonical = Buffer.from(JSON.stringify(relationshipBody(envelopeId, expiresAtMs, parsed.revision, parsed.evidence, proofBinding)));
    try { if (!plaintext.equals(canonical)) throw invalid(); }
    finally { canonical.fill(0); }
    const item = { binding: proofBinding, envelopeId, expiresAtMs, digest: packetDigest };
    const relationshipDigest = digest(JSON.stringify(parsed.evidence));
    const peerKey = discoverRelationship ? `${baseKey}.${peer.id}` : key;
    const peerPrevious = discoverRelationship ? await readState(tx, relationshipInbox, peerKey, receivedRow) : previous;
    const peerRecent = discoverRelationship ? (peerPrevious?.seen ?? []).filter(marker => marker.expiresAtMs > current(expiresAtMs)) : recent;
    const priorReceipt = peerRecent.find(marker => marker.envelopeId === envelopeId);
    if ((!priorReceipt && peerRecent.length === maxSeen) || (priorReceipt && priorReceipt.digest !== packetDigest) ||
        (peerPrevious && peerPrevious.binding !== proofBinding)) throw invalid();
    let status;
    let head;
    if (peerPrevious && parsed.revision <= peerPrevious.revision) {
      if (parsed.revision === peerPrevious.revision && relationshipDigest !== peerPrevious.relationshipDigest) throw invalid();
      head = peerPrevious;
      status = parsed.revision === peerPrevious.revision ? 'duplicate' : 'stale';
    } else {
      const { relayId, generationId } = context.temporaryRoom;
      const result = await stageFriendsRelationshipEvidenceFromTransaction(tx, { storage, localProfileId: profileId,
        peerProfileId: peer.id, localRoot, peerRoot: peer.root, context: { relayId, generationId, senderDeviceId, recipientDeviceId,
          rosterHead: context.rosterHead, routeRevision: context.routeRevision }, evidence: parsed.evidence,
      nowMs: current(expiresAtMs), expiresAtMs: context.expiresAtMs });
      if (!['staged', 'duplicate', 'already-current'].includes(result.status)) throw invalid();
      head = { version: 5, revision: parsed.revision, binding: proofBinding, relationshipDigest };
      status = result.status;
    }
    await writeState(tx, relationshipInbox, peerKey, { ...head, seen: priorReceipt ? peerRecent : [...peerRecent, item] });
    if (discoverRelationship) {
      const saved = { ...item, binding };
      await writeState(tx, inbox, key, { version: 5, revision: 1, binding, relationshipDigest, seen: [...recent, saved] });
      return { saved, status };
    }
    return { saved: item, status };
  }

  async function stageHistory({ operationId, expiresAtMs, expectedRevision = 0 } = {}) {
    if (approvedText && expiresAtMs !== approvedText.review.expiresAtMs) return unavailable;
    return stage(operationId, expectedRevision, expiresAtMs, (tx, previous) => captureHistory(tx, expiresAtMs, previous));
  }

  async function stageSharedPin({ operationId, expiresAtMs } = {}) {
    return stage(operationId, 0, expiresAtMs, tx => pin.capture(tx));
  }

  async function activityPlan(tx) {
    const observation = await presencePolicy.readLocalActivityFromTransaction(tx,
      { requireCurrent: presenceChange.requireCurrent, capActivityDeadline: true });
    if (!observation) return null;
    const now = current();
    const boundAfter = (at, span) => at + Math.min(span, Number.MAX_SAFE_INTEGER - at);
    const { lastActivityAtMs, ...body } = observation;
    const disclose = positive(lastActivityAtMs) && lastActivityAtMs <= now &&
      now < boundAfter(lastActivityAtMs, limits.maxActivityAgeMs);
    const expiresAtMs = Math.min(observation.expiresAtMs, context.expiresAtMs, presencePolicy.authorization.validUntilMs,
      boundAfter(observation.observedAtMs, limits.maxAgeMs),
      disclose ? boundAfter(lastActivityAtMs, limits.maxActivityAgeMs) : Infinity);
    if (observation.observedAtMs > now || expiresAtMs <= now) return null;
    const report = { ...body, expiresAtMs, ...(disclose && { lastActivityAtMs }) };
    // The local action sequence identifies the exact captured observation.
    // The wire sequence is allocated by the existing durable outbox revision,
    // including across route changes; the same operation never re-encrypts.
    const operationId = digest(signatureFrame('pawtalk-friends-own-activity-send-v1', binding, JSON.stringify(report))).slice(0, 32);
    return { operationId, expiresAtMs, report };
  }

  async function readPresenceForSend(tx, operationId, expiresAtMs) {
    if (activity) {
      const plan = await activityPlan(tx);
      return plan?.operationId === operationId && plan.expiresAtMs === expiresAtMs ? plan.report : null;
    }
    const read = presenceRequest ? presencePolicy.readRequestForSend : presencePolicy.readConfirmationForSend;
    return read(tx, { capability, operationId, expiresAtMs, requireCurrent: presenceChange.requireCurrent });
  }

  async function planPresenceActivity() {
    if (!activity || role !== 'sender') return null;
    let expiredRow;
    let observedExpiry;
    try {
      return await writer(storage, context.expiresAtMs, async tx => {
        const previous = await readOutbox(tx, (row, at) => {
          expiredRow = row;
          observedExpiry = at;
        });
        if (previous?.clockFloorAtMs > current()) return null;
        const plan = await activityPlan(tx);
        if (!plan) return null;
        if (previous?.binding === binding && previous.operationId === plan.operationId && previous.accepted) return null;
        return { operationId: plan.operationId, expiresAtMs: plan.expiresAtMs };
      }) ?? null;
    } catch (error) {
      if (error instanceof ScopeLost || error?.code === 'DM_OWN_PRESENCE_POLICY_SCOPE_LOST') return null;
      throw error;
    } finally {
      await rememberOutboxExpiry(expiredRow, observedExpiry);
    }
  }

  async function stagePresenceChange({ operationId, expiresAtMs } = {}) {
    return stage(operationId, undefined, expiresAtMs, tx => readPresenceForSend(tx, operationId, expiresAtMs));
  }

  function publisherPacketDeadline(packetTTL, now) {
    return packetTTL === undefined ? Infinity : now + Math.min(packetTTL, Number.MAX_SAFE_INTEGER - now);
  }

  function publisherOperationId(chainDigest, page, expiresAtMs) {
    return digest(signatureFrame('pawtalk-friends-own-publisher-send-v1', binding, chainDigest,
      String(page), String(expiresAtMs))).slice(0, 32);
  }

  async function stagePublisherHandoff({ operationId, expiresAtMs, page } = {}, { packetTTL } = {}) {
    if (packetTTL !== undefined && !positive(packetTTL)) return unavailable;
    return stage(operationId, undefined, expiresAtMs, async tx => {
      if (expiresAtMs > publisherPacketDeadline(packetTTL, current())) return null;
      const snap = await handoff.capture(tx, page, expiresAtMs);
      return snap && operationId === publisherOperationId(snap.chainDigest, page, expiresAtMs) ? snap : null;
    });
  }

  async function planPublisherHandoff({ packetTTL } = {}) {
    if (role !== 'sender' || (packetTTL !== undefined && !positive(packetTTL))) return null;
    try {
      return await writer(storage, context.expiresAtMs, async tx => {
        const chain = await handoff.currentChain(tx);
        if (!chain) return null;
        const now = current();
        const maximumExpiry = Math.min(context.expiresAtMs, chain.expiresAtMs, publisherPacketDeadline(packetTTL, now));
        const previous = await readState(tx, outbox, key, sentRow);
        const sameChain = previous?.binding === binding && previous.chainDigest === chain.chainDigest;
        // Pages share an assembly deadline. An older queued packet must keep
        // its exact bytes and can be retried once its remaining lifetime fits.
        if (sameChain && previous.expiresAtMs > maximumExpiry) return null;
        // Relay acceptance does not prove installation by an offline device.
        // After the shared deadline, offer the still valid chain from page one.
        const same = sameChain && previous.expiresAtMs > now;
        const expiresAtMs = same ? previous.expiresAtMs : maximumExpiry;
        const page = same ? previous.page + Number(previous.accepted) : 1;
        if (page > chain.proofs.length) return null;
        const operationId = same && !previous.accepted ? previous.operationId :
          publisherOperationId(chain.chainDigest, page, expiresAtMs);
        return { operationId, expiresAtMs, page };
      });
    } catch (error) {
      if (error instanceof ScopeLost) return null;
      throw error;
    }
  }

  function transportCurrent(transport, method) {
    return transport?.role === role && transport.deviceId === deviceId &&
      sameOwnDeviceSyncContext(context, readOwnDeviceSyncContext(transport.context)) && typeof transport[method] === 'function' &&
      typeof transport.requireCurrent === 'function' && transport.requireCurrent() === true;
  }

  async function transfer(transport, method, input, signal, deadline, work, onExpiry) {
    let open = true;
    let called = false;
    let started = false;
    try {
      const reply = await transport[method](input, { signal, async withSend(start) {
        if (!open || called || typeof start !== 'function') throw new ScopeLost();
        called = true;
        const allowed = await writer(storage, deadline, async tx => {
          signal?.throwIfAborted();
          if (!open || !transportCurrent(transport, method) || !await work(tx)) throw new ScopeLost();
          current(deadline, onExpiry);
          signal?.throwIfAborted();
          if (!open || !transportCurrent(transport, method) || (unpin && !unpin.check(tx)) ||
              (interactive && interactive.check(tx) !== true) ||
              (offer?.check && offer.check(tx) !== true) ||
              (contentOutbox?.check && contentOutbox.check(tx) !== true) ||
              (interactiveCompletion && interactiveCompletion.check(tx) !== true)) throw new ScopeLost();
          started = true;
          start();
          return true;
        }, onExpiry, Boolean(offer?.check || contentOutbox?.check));
        if (allowed !== true) throw new ScopeLost();
      } });
      if (!started) throw new ScopeLost();
      signal?.throwIfAborted();
      return reply;
    } finally {
      open = false;
    }
  }

  async function sendPending({ transport, signal } = {}) {
    if (role !== 'sender') return unavailable;
    let row;
    let observedExpiry = 0;
    const noteExpiry = activity ? at => { observedExpiry = Math.max(observedExpiry, at); } : undefined;
    try {
      if (!transportCurrent(transport, 'submit')) return unavailable;
      row = await writer(storage, context.expiresAtMs, tx => readOutbox(tx, (expiredRow, at) => {
        row = expiredRow;
        noteExpiry(at);
      }), noteExpiry);
      if (!row || row.binding !== binding || row.accepted) return unavailable;
      const checkedAt = current(context.expiresAtMs, noteExpiry);
      if (row.clockFloorAtMs > checkedAt) return unavailable;
      if (row.expiresAtMs <= checkedAt) {
        noteExpiry?.(checkedAt);
        return unavailable;
      }
      const reference = referenceFor(row);
      const ciphertext = packetBytes(row.ciphertext);
      async function exactQueued(tx) {
        const live = await readState(tx, outbox, key, sentRow);
        return live && !live.accepted && live.clockFloorAtMs === row.clockFloorAtMs &&
          Object.keys(row).every(field => live[field] === row[field]);
      }
      const accepted = await transfer(transport, 'submit', { ...reference, ciphertext }, signal, row.expiresAtMs, async tx => {
        if (!await exactQueued(tx)) return false;
        if (activity && row.activityObservedAtMs !== undefined) {
          // A newer action is not authority for the original one. Check the
          // exact observation against current privacy and its retirement floor.
          const age = row.expiresAtMs - row.activityObservedAtMs;
          return age <= limits.maxAgeMs && (!row.activitySharesTimestamp || age <= limits.maxActivityAgeMs) &&
            presencePolicy.permitsActivityRetryFromTransaction(tx, { policyRevision: row.activityPolicyRevision,
              observedAtMs: row.activityObservedAtMs, sharesTimestamp: row.activitySharesTimestamp,
              expiresAtMs: row.expiresAtMs, requireCurrent: presenceChange.requireCurrent });
        }
        if (presence) {
          const currentBody = publisher ? await handoff.capture(tx, row.page, row.expiresAtMs)
            : await readPresenceForSend(tx, row.operationId, row.expiresAtMs);
          return currentBody !== null && digest(JSON.stringify(currentBody)) === row.bodyDigest;
        }
        if (offer) {
          const currentBody = await offer.capture(tx, row.expiresAtMs, row.revision);
          return currentBody !== null && digest(JSON.stringify(currentBody)) === row.bodyDigest;
        }
        if (contentOutbox) {
          const currentBody = await contentOutbox.capture(tx, row.expiresAtMs, row.revision);
          return currentBody !== null && digest(JSON.stringify(currentBody)) === row.bodyDigest;
        }
        if (interactiveCompletion) {
          const currentBody = await interactiveCompletion.capture(tx, row.expiresAtMs);
          return currentBody !== null && digest(JSON.stringify(currentBody)) === row.bodyDigest;
        }
        if (relationshipScope) {
          const evidence = outboundClosure ? await captureClosure(tx, row.expiresAtMs) : await captureRelationship(tx);
          return evidence !== null && digest(JSON.stringify(evidence)) === row.bodyDigest;
        }
        if (pin) return (await pin.capture(tx))?.eventId === row.bodyDigest;
        if (unpin) {
          const currentBody = await unpin.capture(tx);
          return currentBody !== null && digest(JSON.stringify(currentBody)) === row.bodyDigest;
        }
        if (!historyScope) return true;
        const snapshot = await captureHistory(tx, row.expiresAtMs, row);
        return snapshot !== null && snapshot.snapshotDigest === row.bodyDigest && snapshot.pages.length >= row.revision;
      }, noteExpiry);
      if (accepted?.status !== 'accepted') return retry;
      return await writer(storage, row.expiresAtMs, async tx => {
        if (!await exactQueued(tx) || !transportCurrent(transport, 'submit')) return unavailable;
        signal?.throwIfAborted();
        await writeState(tx, outbox, key, { ...row, accepted: true });
        return { status: 'relay-accepted', revision: row.revision };
      }, noteExpiry) ?? unavailable;
    } catch (error) {
      return error instanceof ScopeLost || signal?.aborted || !authority.current() ? unavailable : retry;
    } finally {
      if (activity) {
        observeExpiry(clock(), row?.expiresAtMs ?? context.expiresAtMs, noteExpiry);
        await rememberOutboxExpiry(row, observedExpiry);
      }
    }
  }

  async function receive({ reference: input, transport, signal } = {}) {
    const reference = readReference(input);
    if (role !== 'recipient' || !reference || !transportCurrent(transport, 'fetch') || !transportCurrent(transport, 'acknowledge')) return unavailable;
    const { expiresAtMs } = reference;
    if (approvedText && expiresAtMs !== approvedText.review.expiresAtMs) return unavailable;
    const { envelopeId } = reference.address;
    function marker(row) {
      const found = row?.seen.find(item => item.envelopeId === envelopeId);
      if (found && (found.binding !== binding || found.expiresAtMs !== expiresAtMs)) throw invalid();
      return found;
    }
    try {
      // Content-purpose packets can contain thousands of bounded history
      // segments. Their exact replay receipts live in protected shards; one
      // small rolling inbox row cannot carry every live envelope ID.
      const before = contentInbox ? null : await writer(storage, expiresAtMs, tx => readState(tx, inbox, key, receivedRow));
      let saved = marker(before);
      let status = 'duplicate';
      if (!saved) {
        const packet = await transfer(transport, 'fetch', reference, signal, expiresAtMs, () => true);
        if (packet?.expiresAtMs !== expiresAtMs || !Buffer.isBuffer(packet.ciphertext) ||
            !packet.ciphertext.length || packet.ciphertext.length > maxPacketBytes || packet.ciphertext[0] !== api.CiphertextMessageType.Whisper) return unavailable;
        const packetDigest = digest(packet.ciphertext);
        const result = await writer(delivery, expiresAtMs, async tx => {
          signal?.throwIfAborted();
          const previous = await readState(tx, inbox, key, receivedRow);
          const existing = contentInbox ? await readOwnContentReceipt(tx,
            { binding, envelopeId, expiresAtMs, nowMs: current(expiresAtMs) }) : marker(previous);
          if (existing) {
            if (existing.digest !== packetDigest) throw invalid();
            return { saved: existing, status: 'duplicate' };
          }
          const observedAt = current(expiresAtMs);
          const recent = (previous?.seen ?? []).filter(item => item.expiresAtMs > observedAt);
          // Never discard a live duplicate proof. A lost acknowledgement can
          // be retried without touching the session until its envelope expires.
          if (recent.length === maxSeen && !contentInbox) return null;
          const plaintext = await tx.decryptMessage(reference.address, packet.ciphertext);
          try {
            if (relationshipScope) {
              const result = await receiveRelationship(tx, plaintext, envelopeId, expiresAtMs, previous, packetDigest, recent);
              signal?.throwIfAborted();
              return result;
            }
            if (contentInbox) {
              const body = readContentPacket(plaintext, binding, envelopeId, expiresAtMs);
              if (body.kind !== 'consent-vote' && await contentInbox.authorizeData(tx, body) !== true) throw invalid();
              const outcome = await contentInbox.apply(tx, body);
              if (!['applied', 'duplicate'].includes(outcome)) throw invalid();
              const item = { binding, envelopeId, expiresAtMs, digest: packetDigest };
              await recordOwnContentReceipt(tx, { binding, envelopeId, expiresAtMs,
                digest: packetDigest, nowMs: observedAt });
              await writeState(tx, inbox, key, { version: 10, revision: (previous?.revision ?? 0) + 1,
                binding, contentDigest: body.digest, seen: [...recent.slice(-(maxSeen - 1)), item] });
              signal?.throwIfAborted();
              return { saved: item, status: outcome };
            }
            if (offer) {
              const body = readOfferPacket(plaintext, binding, envelopeId, expiresAtMs);
              const offerDigest = digest(JSON.stringify(body.offer));
              if (previous?.revision === body.revision && previous.offerDigest !== offerDigest) throw invalid();
              if (body.revision !== (previous?.revision ?? 0) + 1 &&
                  !(previous?.revision === body.revision && previous.offerDigest === offerDigest)) throw invalid();
              const changed = !previous || body.revision > previous.revision;
              const outcome = changed ? await offer.apply(tx, body.offer, expiresAtMs, body.revision) : 'duplicate';
              if (!['applied', 'duplicate'].includes(outcome)) throw invalid();
              const item = { binding, envelopeId, expiresAtMs, digest: packetDigest };
              await writeState(tx, inbox, key, { version: 7, revision: changed ? body.revision : previous.revision, binding,
                offerDigest: changed ? offerDigest : previous.offerDigest, seen: [...recent, item] });
              signal?.throwIfAborted();
              return { saved: item, status: changed ? outcome : 'duplicate' };
            }
            if (interactiveCompletion) {
              const scope = { peerId: interactiveCompletion.peerId, episodeId: interactiveCompletion.episodeId,
                transferId: interactiveCompletion.transferId, eventId: interactiveCompletion.eventId,
                snapshotDigest: interactiveCompletion.snapshotDigest };
              const body = readCompletionPacket(plaintext, binding, envelopeId, expiresAtMs, scope);
              const completionDigest = digest(JSON.stringify(scope));
              if (previous && (previous.binding !== binding || previous.completionDigest !== completionDigest ||
                  body.revision > previous.revision + 1)) throw invalid();
              const changed = !previous || body.revision > previous.revision;
              const outcome = changed ? await interactiveCompletion.apply(tx, body) : 'duplicate';
              if (!['applied', 'duplicate'].includes(outcome)) throw invalid();
              const item = { binding, envelopeId, expiresAtMs, digest: packetDigest };
              await writeState(tx, inbox, key, { version: 8, revision: changed ? body.revision : previous.revision,
                binding, completionDigest, seen: [...recent, item] });
              return { saved: item, status: changed ? outcome : 'duplicate' };
            }
            if (presence) {
              const status = publisher ? await handoff.apply(tx, plaintext, binding, envelopeId, expiresAtMs)
                : activity ? (await activityState.stageReceivedFromTransaction(tx,
                    { capability, reference, plaintext, requireCurrent: presenceChange.requireCurrent })).status
                : (await (presenceRequest ? presencePolicy.stageReceivedRequest : presencePolicy.stageReceivedConfirmation)(
                    tx, { capability, reference, plaintext, requireCurrent: presenceChange.requireCurrent })).status;
              if (!['pending', 'confirmed', 'stale', 'duplicate', 'quarantined', 'staged', 'applied'].includes(status)) throw invalid();
              const item = { binding, envelopeId, expiresAtMs, digest: packetDigest };
              await writeState(tx, inbox, key, { version: 4, revision: 1, binding, presenceDigest: packetDigest, seen: [...recent, item] });
              signal?.throwIfAborted();
              return { saved: item, status };
            }
            if (unpin) {
              const status = await unpin.apply(tx, plaintext, binding, envelopeId, expiresAtMs, packetDigest);
              const item = { binding, envelopeId, expiresAtMs, digest: packetDigest };
              await writeState(tx, inbox, key, { version: 6, revision: 1, binding, unpinDigest: packetDigest, seen: [...recent, item] });
              signal?.throwIfAborted();
              return { saved: item, status };
            }
            if (pin && (!Buffer.isBuffer(plaintext) || !plaintext.length || plaintext.length > maxPacketBytes)) throw invalid();
            const body = pin ? pin.decode(plaintext, binding, envelopeId, expiresAtMs)
              : historyScope ? readHistoryBody(plaintext, envelopeId, expiresAtMs) : readBody(plaintext, binding, { envelopeId, expiresAtMs });
            const valueField = pin ? 'sharedPinDigest' : historyScope ? 'historyDigest' : 'nickname';
            const bodyValue = pin ? body.event.eventId : historyScope ? body.snapshotDigest : body.nickname;
            if (previous?.revision === body.revision && (previous[valueField] !== bodyValue || previous.binding !== binding)) throw invalid();
            const item = { binding, envelopeId, expiresAtMs, digest: packetDigest };
            const changed = !previous || body.revision > previous.revision;
            const historyStatus = historyScope ? await saveHistoryPage(tx, previous, body) : undefined;
            const pinStatus = pin ? await pin.apply(tx, body.event) : undefined;
            // A missing predecessor must roll back this decrypt and leave the
            // Relay copy available under the same approved operation.
            if (pinStatus === 'waiting-for-predecessor') throw invalid();
            const head = changed ? { version: pin ? 3 : historyScope ? 2 : 1, revision: body.revision, binding, [valueField]: bodyValue,
              ...(historyScope && { pageCount: body.pageCount, historyExpiresAtMs: body.expiresAtMs }),
              ...(interactive && { importComplete: ['applied', 'duplicate'].includes(historyStatus) }),
              ...(approvedText && { reviewedRowCount: approvedText.review.rowCount }) }
              : { version: pin ? 3 : 1, revision: previous.revision, binding: previous.binding, [valueField]: previous[valueField] };
            await writeState(tx, inbox, key, { ...head, seen: [...recent, item] });
            signal?.throwIfAborted();
            return { saved: item, status: pinStatus ?? historyStatus ?? (changed ? 'applied' : body.revision < previous.revision ? 'stale' : 'duplicate') };
          } finally {
            if (Buffer.isBuffer(plaintext)) plaintext.fill(0);
          }
        });
        if (!result) return authority.current() ? retry : unavailable;
        ({ saved, status } = result);
        if (notifyClosure && result.closedPeerId) {
          void Promise.resolve().then(() => relationshipScope.onRelationshipClosed(profileId, result.closedPeerId)).catch(() => {});
        }
        if (notifyActivity && status === 'applied') {
          void Promise.resolve().then(() => {
            if (!signal?.aborted && presenceChange.requireCurrent()) presenceChange.onActivityCommitted();
          }).catch(() => {});
        }
      }
      const result = await transfer(transport, 'acknowledge', { ...reference, digest: saved.digest }, signal, expiresAtMs, async tx => {
        const existing = contentInbox ? await readOwnContentReceipt(tx,
          { binding, envelopeId, expiresAtMs, nowMs: current(expiresAtMs) }) :
          marker(await readState(tx, inbox, key, receivedRow));
        return existing?.digest === saved.digest;
      });
      current(expiresAtMs);
      return result?.status === 'acknowledged' ? { status, acknowledged: true } : retry;
    } catch (error) {
      if (publisher && error instanceof AwaitingPublisherPage && !signal?.aborted) {
        try {
          current(expiresAtMs);
          return { status: 'awaiting-publisher-page', page: error.page };
        } catch { return unavailable; }
      }
      return error instanceof ScopeLost || signal?.aborted || !authority.current() ? unavailable : retry;
    }
  }

  async function readNickname() {
    if (role !== 'recipient') return unavailable;
    try {
      return await writer(storage, context.expiresAtMs, async tx => {
        const saved = await readState(tx, inbox, key, receivedRow);
        return saved?.binding === binding ? { status: 'ready', revision: saved.revision, nickname: saved.nickname } : unavailable;
      }) ?? unavailable;
    } catch (error) {
      if (error instanceof ScopeLost) return unavailable;
      throw error;
    }
  }

  async function readHistoryProgress() {
    try {
      return await writer(storage, context.expiresAtMs, async tx => {
        if (role === 'sender') {
          const row = await readState(tx, outbox, key, sentRow);
          if (row && (row.binding !== binding || row.expiresAtMs <= current())) return unavailable;
          const stagedThrough = row?.revision ?? 0;
          const relayAcceptedThrough = stagedThrough - (row && !row.accepted ? 1 : 0);
          const snapshot = interactive && row && await captureHistory(tx, row.expiresAtMs, row);
          return { status: 'progress', stagedThrough, relayAcceptedThrough,
            ...(interactive && { complete: !!snapshot && relayAcceptedThrough === snapshot.pages.length }) };
        }
        const row = await readState(tx, inbox, key, receivedRow);
        if (row && (row.binding !== binding || row.historyExpiresAtMs <= current())) return unavailable;
        return { status: 'progress', stagedThrough: row?.revision ?? 0,
          complete: !!row && row.revision === row.pageCount && (!interactive || row.importComplete) };
      }) ?? unavailable;
    } catch (error) {
      if (error instanceof ScopeLost) return unavailable;
      throw error;
    }
  }

  async function checkSharedPin() {
    try { return await writer(storage, context.expiresAtMs, () => true) === true; }
    catch (error) { if (error instanceof ScopeLost) return false; throw error; }
  }

  async function readSubmission(operationId) {
    if (role !== 'sender' || !isOperation(operationId)) return unavailable;
    try {
      return await writer(storage, context.expiresAtMs, async tx => {
        const row = await readState(tx, outbox, key, readSent);
        if (!row || row.binding !== binding || row.operationId !== operationId || row.expiresAtMs <= current()) return unavailable;
        return { status: row.accepted ? 'relay-accepted' : 'queued', reference: referenceFor(row) };
      }) ?? unavailable;
    } catch (error) { if (error instanceof ScopeLost) return unavailable; throw error; }
  }

  if (publisher) return Object.freeze({ stagePublisherHandoff, planPublisherHandoff, sendPending, receive });
  if (presence) return Object.freeze({ stagePresenceChange, sendPending, receive, ...(activity && { planPresenceActivity }) });
  if (pin) return Object.freeze({ stageSharedPin, sendPending, receive, checkSharedPin, readSharedPinSubmission: readSubmission });
  if (unpin) return Object.freeze({ stageSharedUnpin: expiresAtMs => stage(unpin.operationId, 0, expiresAtMs, unpin.capture),
    sendPending, receive, readSharedUnpinSubmission: () => readSubmission(unpin.operationId) });
  if (discoverRelationship) return Object.freeze({ receive });
  if (outboundClosure) return Object.freeze({ planClosure, stageClosure, sendPending });
  if (relationshipScope) return Object.freeze({ planRelationship, stageRelationship, sendPending, receive, readRelationshipSubmission: readSubmission });
  if (contentOutbox) return Object.freeze({ stageContentPacket, sendPending,
    readContentProgress: readOfferProgress, retireAcceptedContentInTransaction,
    discardExpiredContentInTransaction });
  if (contentInbox) return Object.freeze({ receive });
  if (offer) return role === 'sender' ? Object.freeze({ stageOffer, sendPending, readOfferProgress }) : Object.freeze({ receive });
  if (interactiveCompletion) return role === 'sender'
    ? Object.freeze({ stageCompletion, sendPending, readCompletionProgress }) : Object.freeze({ receive });
  return historyScope ? Object.freeze({ [interactive ? 'stageInteractive' : preview ? 'stageThumbnail' : attachmentScope ? 'stageHistoryAttachment' : 'stageHistoryText']: stageHistory,
    sendPending, receive, readHistoryProgress, ...(interactive && role === 'recipient' && { readCompletedInteractiveInTransaction }) })
    : Object.freeze({ stageNickname, sendPending, receive, readNickname });
}

module.exports = { createDMOwnDeviceSync, encodeOwnDeviceContentPacket: contentPacket,
  decodeOwnDeviceContentPacket: readContentPacket };
