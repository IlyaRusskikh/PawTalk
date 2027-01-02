'use strict';

const https = require('node:https');
const { createHash } = require('node:crypto');
const { AsyncLocalStorage } = require('node:async_hooks');
const { addAbortSignal, Readable } = require('node:stream');
const { maximumRosterChainProofs } = require('../../../../shared/dm-roster-checkpoint.mjs');
const { friendsRosterWriterFrame, friendsRosterRecordFrame } = require('../../../../shared/friends-device-roster.mjs');
const { assertRelayTLSPin, openAutomaticRelayTLS } = require('./dm-relay-connection.cjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');
const { validSharedCommunityConsentAction } = require('./friends-common-community-action.cjs');
const { sharedCommunityReadQueryDigest } = require('./friends-common-community-read.cjs');
const { storedRequestDigest } = require('./friends-common-community-stored-proof.cjs');
const { rosterPublicationWire } = require('./dm-roster-reader.cjs');
const { parseFriendsSignalPreKeyProof } = require('./friends-signal-prekey.cjs');
const { prepareF7DecisionFrame } = require('./friends-preaccept-decision-frame-v7.cjs');
const { readTemporaryOwnDeviceConsentOffer, readTemporaryOwnDeviceConsentPrepare, readTemporaryOwnDeviceConsentConfirm,
  readTemporaryOwnDeviceConsentRevoke, readTemporaryOwnDeviceConsentConfirmation, readTemporaryOwnDeviceConsentRevocation } =
  require('./friends-temporary-own-device-consent.cjs');
const { readTemporarySiblingReactivationVote } = require('./friends-temporary-sibling-reactivation.cjs');
const { friendsReadReceiptCapability, maxFriendsReadReceiptCapabilityLifetimeMs,
  friendsFileGalleryCapability, friendsFilePreviewCapability, isFriendsStandbyCapability,
  friendsStandbyTextCapability } = require('./friends-read-receipt-capability.cjs');

const endpoint = '/api/dm/v1/mailbox';
const maxCiphertextBytes = 256 * 1024;
const maxWireBytes = 4 * Math.ceil(maxCiphertextBytes / 3) + 1024;
const maxAttachedMessageWireBytes = 4 * Math.ceil(maxCiphertextBytes / 3) + 4096;
const maxAttachmentsPerMessage = 32;
const maxControlBytes = 4096;
const maxClosureControlBytes = 8192;
const maxClosurePendingBytes = 16 * 1024;
const maxPendingPageBytes = 8192;
const maxPendingPageItems = 16;
const maxSignalIdentityBytes = 1024;
const maxConsentReceiptBytes = 1024;
const maxReadReceiptCapabilityBytes = 1024;
const maxRosterProofBytes = 8192;
const maxFriendSenderBytes = 2 * maxRosterProofBytes + maxSignalIdentityBytes + 2176;
const maxFriendRosterChainBytes = maximumRosterChainProofs * maxRosterProofBytes + 128;
const maxFriendTargetBytes = maxFriendRosterChainBytes + maxRosterProofBytes + 256;
const requestTimeoutMs = 5000;
const transferTimeoutMs = 120_000;
const attachmentChunkBytes = 64 * 1024;
const maxAttachmentUploadChunkBytes = 1024 * 1024;
const maxPendingCalls = 8;
const claimFields = ['relayId', 'generationId', 'profileId', 'deviceId', 'rosterHead'];
const challengeFields = [...claimFields, 'scopes', 'runtimeId', 'nonce', 'issuedMs', 'expiresMs'];
const signalIdentityFields = ['version', 'profileId', 'deviceId', 'rosterHead', 'signalPublicKey', 'signature'];
const readReceiptCapabilityFields = ['version', 'feature', ...claimFields, 'signalPublicKey', 'issuedAtMs', 'expiresAtMs', 'signature'];
const filePreviewCapabilityFields = [...readReceiptCapabilityFields, 'consentDigest', 'routeRevision', 'supported'];
const authenticated = new WeakMap();
const directScopes = Object.freeze({ send: 4, receive: 8 });
const directConsentScopes = directScopes.send | directScopes.receive;
const friendRequestScopes = Object.freeze({ submit: 1, receive: 2 });
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function mailboxError(reason) {
  return Object.assign(new Error('Relay mailbox ' + reason.toLowerCase()), { code: 'DM_RELAY_MAILBOX_' + reason });
}

function hex(value, size = 64) {
  return typeof value === 'string' && value.length === size && !/[^a-f0-9]/.test(value);
}

function timestamp(value) {
  return Number.isSafeInteger(value) && value > 0;
}

function isShape(value, keys) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

function f7Proof(value, kind) {
  return Boolean(prepareF7DecisionFrame(kind, value) && base64url(value.signature, 64) &&
    Buffer.byteLength(JSON.stringify(value)) <= 2048);
}

function f7Handoff(input) {
  const { decisionGenesis: genesis, decisionTransfer: transfer, decisionAck: ack } = input;
  const scope = genesis?.scope;
  if (!f7Proof(genesis, 'genesis') || !f7Proof(transfer, 'transfer') ||
      !f7Proof(ack, 'ack') || transfer.predecessorProtocol !== 7 ||
      ack.predecessorProtocol !== 7 ||
      scope.localProfileId !== transfer.scope.localProfileId ||
      scope.peerProfileId !== transfer.scope.peerProfileId ||
      scope.requestId !== input.requestId || scope.requestId !== transfer.scope.requestId ||
      scope.requestDigest !== transfer.scope.requestDigest ||
      ack.requestId !== input.requestId || ack.requestDigest !== scope.requestDigest ||
      ack.intentDigest !== createHash('sha256').update(JSON.stringify(transfer)).digest('hex') ||
      ack.fromEpoch !== transfer.fromEpoch || ack.toEpoch !== transfer.toEpoch ||
      ack.fromDeviceId !== transfer.fromDeviceId || ack.toDeviceId !== transfer.toDeviceId ||
      ack.predecessor !== transfer.predecessor) return false;
  return true;
}

function base64url(value, bytes) {
  if (typeof value !== 'string' || value.length !== Math.ceil(bytes * 4 / 3)) return false;
  const decoded = Buffer.from(value, 'base64url');
  return decoded.length === bytes && decoded.toString('base64url') === value;
}

function readReceiptCapabilityProof(proof, selected, expected = friendsReadReceiptCapability) {
  const preview = expected === friendsFilePreviewCapability;
  const fields = preview ? filePreviewCapabilityFields : readReceiptCapabilityFields;
  if (!isShape(proof, fields) || Reflect.ownKeys(proof).length !== fields.length) return null;
  const result = Object.fromEntries(fields.map(field => [field, proof[field]]));
  const { version, feature, relayId, generationId, profileId, deviceId, rosterHead, signalPublicKey, issuedAtMs, expiresAtMs, signature } = result;
  if (version !== 1 || feature !== expected || relayId !== selected.relayId || generationId !== selected.generationId ||
      ![profileId, deviceId, rosterHead].every(value => hex(value)) || !base64url(signalPublicKey, 33) ||
      Buffer.from(signalPublicKey, 'base64url')[0] !== 0x05 || !base64url(signature, 64) || !timestamp(issuedAtMs) ||
      !timestamp(expiresAtMs) || expiresAtMs <= issuedAtMs || expiresAtMs - issuedAtMs > maxFriendsReadReceiptCapabilityLifetimeMs ||
      (preview && (!hex(result.consentDigest) || !timestamp(result.routeRevision) || typeof result.supported !== 'boolean'))) return null;
  return Object.freeze(result);
}

function challengeFrom(reply, expected) {
  const challenge = reply?.challenge;
  if (!isShape(reply, ['challenge']) || !isShape(challenge, challengeFields)
    || !claimFields.every(field => challenge[field] === expected[field]) || challenge.scopes !== expected.scopes
    || !hex(challenge.runtimeId, 32) || !hex(challenge.nonce)
    || !timestamp(challenge.issuedMs) || !timestamp(challenge.expiresMs) || challenge.expiresMs <= challenge.issuedMs) {
    throw mailboxError('PROTOCOL');
  }
  return Object.freeze(challenge);
}

function credentialFrom(reply) {
  const token = reply?.credential;
  if (!isShape(reply, ['credential']) || typeof token !== 'string' || !token.startsWith('ptrel1.')
    || !base64url(token.slice('ptrel1.'.length), 32)) throw mailboxError('PROTOCOL');
  return token;
}

function requireSequence(sequence) {
  if (typeof sequence !== 'string' || sequence.length > 19 || !/^[1-9]/.test(sequence)
    || /[^0-9]/.test(sequence) || BigInt(sequence) > 9223372036854775807n) throw mailboxError('PROTOCOL');
  return sequence;
}

function sequenceFrom(reply) {
  if (!isShape(reply, ['sequence'])) throw mailboxError('PROTOCOL');
  return requireSequence(reply.sequence);
}

function attachmentId(value) {
  return hex(value) && value !== '0'.repeat(64);
}

function attachmentReservationFrom(reply) {
  if (!isShape(reply, ['objectId', 'state']) || !attachmentId(reply.objectId)
      || (reply.state !== 'reserved' && reply.state !== 'published')) throw mailboxError('PROTOCOL');
  return { objectId: reply.objectId, state: reply.state };
}

function attachmentReservationV2From(reply) {
  if (!isShape(reply, ['objectId', 'state', 'routeRevision']) || !timestamp(reply.routeRevision)) throw mailboxError('PROTOCOL');
  return { ...attachmentReservationFrom({ objectId: reply.objectId, state: reply.state }), routeRevision: reply.routeRevision };
}

function attachmentUploadProgressFrom(reply, objectId, ciphertextBytes) {
  if (!isShape(reply, ['objectId', 'state', 'offset']) || reply.objectId !== objectId
      || (reply.state !== 'reserved' && reply.state !== 'published') || !Number.isSafeInteger(reply.offset)
      || reply.offset < 0 || reply.offset > ciphertextBytes
      || (reply.state === 'published' && reply.offset !== ciphertextBytes)) throw mailboxError('PROTOCOL');
  return { objectId, state: reply.state, offset: reply.offset };
}

function friendCodeIssueFrom(reply) {
  if (!isShape(reply, ['friendCode', 'expiresAtMs']) || !base64url(reply.friendCode, 32)
    || !timestamp(reply.expiresAtMs)) throw mailboxError('PROTOCOL');
  return { friendCode: reply.friendCode, expiresAtMs: reply.expiresAtMs };
}

function friendRequestAcceptanceFrom(reply, requestedExpiry) {
  if (!isShape(reply, ['sequence', 'expiresAtMs']) || !timestamp(reply.expiresAtMs)
    || reply.expiresAtMs > requestedExpiry) throw mailboxError('PROTOCOL');
  return { sequence: requireSequence(reply.sequence), expiresAtMs: reply.expiresAtMs };
}

function envelopeFrom(reply) {
  const ciphertext = reply?.ciphertext;
  if (!isShape(reply, ['ciphertext', 'expiresAtMs']) || !timestamp(reply.expiresAtMs)
    || typeof ciphertext !== 'string' || !ciphertext.length || ciphertext.length > 4 * Math.ceil(maxCiphertextBytes / 3)) {
    throw mailboxError('PROTOCOL');
  }
  const decoded = Buffer.from(ciphertext, 'base64');
  if (!decoded.length || decoded.length > maxCiphertextBytes || decoded.toString('base64') !== ciphertext) {
    throw mailboxError('PROTOCOL');
  }
  return { ciphertext: decoded, expiresAtMs: reply.expiresAtMs };
}

function validatePendingPage(reply, cursor) {
  if (!isShape(reply, ['items', 'nextCursor']) || !Array.isArray(reply.items)
      || reply.items.length > maxPendingPageItems
      || (reply.nextCursor !== null && (!hex(reply.nextCursor) || reply.nextCursor === cursor))) {
    throw mailboxError('PROTOCOL');
  }
}

function pendingFrom(reply, cursor) {
  validatePendingPage(reply, cursor);
  let previous = '';
  for (const item of reply.items) {
    if (!isShape(item, ['senderId', 'senderDeviceId', 'envelopeId', 'expiresAtMs'])
        || !hex(item.senderId) || !hex(item.senderDeviceId) || !hex(item.envelopeId)
        || !timestamp(item.expiresAtMs)) throw mailboxError('PROTOCOL');
    const key = item.senderId + item.senderDeviceId + item.envelopeId;
    if (key <= previous) throw mailboxError('PROTOCOL');
    previous = key;
  }
  return reply;
}

function pendingFriendRequestsFrom(reply, cursor) {
  validatePendingPage(reply, cursor);
  let previous = '';
  for (const item of reply.items) {
    if (!isShape(item, ['senderId', 'requestId', 'expiresAtMs'])
        || !hex(item.senderId) || !hex(item.requestId) || !timestamp(item.expiresAtMs)) {
      throw mailboxError('PROTOCOL');
    }
    const key = item.senderId + item.requestId;
    if (key <= previous) throw mailboxError('PROTOCOL');
    previous = key;
  }
  return reply;
}

function pendingOpaqueFriendEventsFrom(reply, cursor) {
  validatePendingPage(reply, cursor);
  const seen = new Set();
  for (const item of reply.items) {
    if (!isShape(item, ['senderId', 'senderDeviceId', 'requestId', 'eventId', 'expiresAtMs']) ||
        !hex(item.senderId) || !hex(item.senderDeviceId) || !hex(item.requestId) || !hex(item.eventId) ||
        !timestamp(item.expiresAtMs) || seen.has(item.eventId)) throw mailboxError('PROTOCOL');
    seen.add(item.eventId);
  }
  return reply;
}

function pendingOpaqueFriendReceiptsFrom(reply, cursor) {
  validatePendingPage(reply, cursor);
  const seen = new Set();
  for (const item of reply.items) {
    if (!isShape(item, ['senderId', 'senderDeviceId', 'requestId', 'envelopeId', 'expiresAtMs']) ||
        !hex(item.senderId) || !hex(item.senderDeviceId) || !hex(item.requestId) ||
        !hex(item.envelopeId) || !timestamp(item.expiresAtMs) || seen.has(item.envelopeId)) {
      throw mailboxError('PROTOCOL');
    }
    seen.add(item.envelopeId);
  }
  return reply;
}

function signalIdentityProof(proof) {
  if (!isShape(proof, signalIdentityFields)) return null;
  const { version, profileId, deviceId, rosterHead, signalPublicKey, signature } = proof;
  if (version !== 1 || !hex(profileId) || !hex(deviceId) || !hex(rosterHead)
      || !base64url(signalPublicKey, 33) || !base64url(signature, 64)) return null;
  return { version, profileId, deviceId, rosterHead, signalPublicKey, signature };
}

function friendRequestBody(input, profileId, beforeSend, withSend) {
  const { recipientId, requestId, friendCode, expiresAtMs, ciphertext } = input ?? {};
  if (!hex(recipientId) || recipientId === profileId || !hex(requestId) || !base64url(friendCode, 32)
    || !timestamp(expiresAtMs) || !Buffer.isBuffer(ciphertext) || !ciphertext.length
    || ciphertext.length > maxCiphertextBytes || !validSendGuards(beforeSend, withSend)) {
    throw mailboxError('INVALID');
  }
  return { recipientId, requestId, friendCode, expiresAtMs, ciphertext: ciphertext.toString('base64') };
}

function validSendGuards(beforeSend, withSend) {
  return withSend === undefined
    ? beforeSend === undefined || typeof beforeSend === 'function'
    : beforeSend === undefined && typeof withSend === 'function';
}

function friendRoster(roster, senderDeviceId) {
  if (!isShape(roster, ['version', 'root', 'approval', 'record']) || roster.version !== 2
    || !base64url(roster.root, 32)) throw mailboxError('PROTOCOL');
  const { approval, record } = roster;
  if (!isShape(approval, ['writerDevice', 'writerKey', 'afterRevision', 'afterDigest', 'formerAuthority', 'validUntilMs', 'signature'])
    || !hex(approval.writerDevice) || !base64url(approval.writerKey, 32)
    || !Number.isSafeInteger(approval.afterRevision) || approval.afterRevision < 0
    || !(approval.afterRevision === 0
      ? approval.afterDigest === '' && approval.formerAuthority === ''
      : hex(approval.afterDigest) && hex(approval.formerAuthority))
    || !timestamp(approval.validUntilMs) || !base64url(approval.signature, 64)
    || !isShape(record, ['revision', 'predecessor', 'expiresAtMs', 'devices', 'signature'])
    || !timestamp(record.revision) || record.revision <= approval.afterRevision
    || !(record.revision === 1 ? record.predecessor === '' : hex(record.predecessor))
    || !timestamp(record.expiresAtMs) || record.expiresAtMs > approval.validUntilMs
    || !base64url(record.signature, 64) || !Array.isArray(record.devices)
    || record.devices.length === 0 || record.devices.length > 10) throw mailboxError('PROTOCOL');
  let previous = '';
  for (const device of record.devices) {
    if (!isShape(device, ['deviceId', 'deviceKey']) || !hex(device.deviceId)
      || device.deviceId <= previous || !base64url(device.deviceKey, 32)) throw mailboxError('PROTOCOL');
    previous = device.deviceId;
    Object.freeze(device);
  }
  if (senderDeviceId !== undefined && !record.devices.some(device => device.deviceId === senderDeviceId)) {
    throw mailboxError('PROTOCOL');
  }
  Object.freeze(record.devices);
  Object.freeze(record);
  Object.freeze(approval);
  return Object.freeze(roster);
}

function friendRequestSenderFrom(reply, senderId) {
  const commitment = reply?.requestCommitment;
  const base = commitment === undefined ? reply : { ...reply, requestCommitment: undefined };
  if (commitment !== undefined && (!isShape(commitment, ['version', 'relayId', 'generationId', 'requestId',
    'requestDigest', 'requesterId', 'requesterRoot', 'recipientId', 'recipientDeviceId', 'expiresAtMs', 'signature']) ||
      commitment.version !== 1)) throw mailboxError('PROTOCOL');
  if (commitment !== undefined) delete base.requestCommitment;
  const hasHistory = isShape(base, ['proof', 'roster', 'previousRoster', 'verifiedAtMs']);
  const proof = hasHistory || isShape(base, ['proof', 'roster']) ? signalIdentityProof(reply.proof) : null;
  if (!proof || proof.profileId !== senderId) throw mailboxError('PROTOCOL');
  const roster = friendRoster(reply.roster, proof.deviceId);
  // These public facts still require roster and signature verification.
  if (!hasHistory) return Object.freeze({ proof: Object.freeze(proof), roster,
    ...(commitment !== undefined && { requestCommitment: Object.freeze({ ...commitment }) }) });
  const previousRoster = friendRoster(reply.previousRoster, proof.deviceId);
  const { verifiedAtMs } = reply;
  if (!timestamp(verifiedAtMs) || verifiedAtMs >= previousRoster.record.expiresAtMs
    || previousRoster.root !== roster.root || previousRoster.record.revision >= roster.record.revision) {
    throw mailboxError('PROTOCOL');
  }
  return Object.freeze({ proof: Object.freeze(proof), roster, previousRoster, verifiedAtMs,
    ...(commitment !== undefined && { requestCommitment: Object.freeze({ ...commitment }) }) });
}

function friendRosterChainFrom(reply, knownRevision) {
  if (!isShape(reply, ['chain']) || !Array.isArray(reply.chain) || reply.chain.length === 0
    || reply.chain.length > maximumRosterChainProofs || knownRevision > Number.MAX_SAFE_INTEGER - reply.chain.length) {
    throw mailboxError('PROTOCOL');
  }
  const chain = reply.chain.map(proof => friendRoster(proof));
  if (chain.some((proof, index) => proof.root !== chain[0].root || proof.record.revision !== knownRevision + index)) {
    throw mailboxError('PROTOCOL');
  }
  return Object.freeze(chain);
}

function rosterProofHead({ root, approval, record }) {
  const authority = createHash('sha256').update(friendsRosterWriterFrame(root, approval))
    .update(Buffer.from(approval.signature, 'base64url')).digest('hex');
  return createHash('sha256').update(friendsRosterRecordFrame(root, authority, record))
    .update(Buffer.from(record.signature, 'base64url')).digest('hex');
}

function consentRosterFrom(reply, { knownRevision, knownHead }) {
  if (!isShape(reply, ['roster', 'chain']) || !Array.isArray(reply.chain)) throw mailboxError('PROTOCOL');
  const roster = friendRoster(reply.roster);
  const missing = roster.record.revision - knownRevision;
  if (missing < 0 || missing > maximumRosterChainProofs || reply.chain.length !== missing) throw mailboxError('PROTOCOL');
  const chain = missing ? friendRosterChainFrom({ chain: reply.chain }, knownRevision) : Object.freeze([]);
  const path = [...chain, roster];
  let predecessor = knownHead;
  for (const [index, proof] of path.entries()) {
    if (proof.root !== roster.root || (index > 0 && proof.record.predecessor !== predecessor)) throw mailboxError('PROTOCOL');
    const head = rosterProofHead(proof);
    if (index === 0 && head !== knownHead) throw mailboxError('PROTOCOL');
    predecessor = head;
  }
  // The protected roster reader still verifies signatures and the pinned root.
  return Object.freeze({ roster, chain });
}

function friendTargetFrom(reply, { knownRevision, recipientDeviceId }) {
  if (!isShape(reply, ['peerDeviceId', 'issuedNotBeforeMs', 'expiresAtMs', 'roster', 'chain'])) throw mailboxError('PROTOCOL');
  const { peerDeviceId, issuedNotBeforeMs, expiresAtMs } = reply;
  if (!hex(peerDeviceId) || (recipientDeviceId !== '' && recipientDeviceId !== peerDeviceId) ||
      !timestamp(issuedNotBeforeMs) || !timestamp(expiresAtMs) || issuedNotBeforeMs >= expiresAtMs ||
      !Array.isArray(reply.chain) || reply.chain.length > maximumRosterChainProofs) throw mailboxError('PROTOCOL');
  const roster = friendRoster(reply.roster, peerDeviceId);
  const expected = knownRevision === 0 ? 0 : roster.record.revision - knownRevision;
  if (reply.chain.length !== expected) throw mailboxError('PROTOCOL');
  const chain = expected === 0 ? Object.freeze([]) : friendRosterChainFrom({ chain: reply.chain }, knownRevision);
  if (chain.length && chain[0].root !== roster.root) throw mailboxError('PROTOCOL');
  // DMRosterReader verifies the signed root, checkpoint digest and ancestry.
  return Object.freeze({ peerDeviceId, issuedNotBeforeMs, expiresAtMs, roster, chain });
}

function consentReceiptFrom(reply) {
  if (!isShape(reply, ['ciphertext'])) throw mailboxError('PROTOCOL');
  const { ciphertext } = reply;
  if (ciphertext === null) return null;
  if (typeof ciphertext !== 'string' || ciphertext.length > 4 * Math.ceil(maxConsentReceiptBytes / 3)) {
    throw mailboxError('PROTOCOL');
  }
  const bytes = Buffer.from(ciphertext, 'base64');
  if (bytes.length < 2 || bytes.length > maxConsentReceiptBytes || bytes.toString('base64') !== ciphertext) {
    throw mailboxError('PROTOCOL');
  }
  return bytes;
}

function acknowledgementFrom(reply) {
  if (!isShape(reply, ['ok']) || reply.ok !== true) throw mailboxError('PROTOCOL');
}

function requireDirectMailbox(mailbox, profileId, deviceId, operation) {
  const session = authenticated.get(mailbox);
  const scope = directScopes[operation];
  if (session && performance.now() >= session.refreshAt) mailbox.close();
  if (!session || session.signal.aborted || session.profileId !== profileId || session.deviceId !== deviceId ||
      !scope || (session.scopes & scope) !== scope) throw mailboxError('DENIED');
}

function readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, operation) {
  requireDirectMailbox(mailbox, profileId, deviceId, operation);
  return authenticated.get(mailbox).route;
}

function readAuthenticatedDirectMailboxStorage(mailbox, profileId, deviceId, operation = 'send') {
  requireDirectMailbox(mailbox, profileId, deviceId, operation);
  return authenticated.get(mailbox).storageClass;
}

// A live receive session can identify the exact verified return route without
// exposing the bearer, signing material or other routes on the profile.
function readAuthenticatedFriendRequestRoute(mailbox, { profileId, deviceId }) {
  const session = authenticated.get(mailbox);
  if (!session) return null;
  if (session.signal.aborted || session.profileId !== profileId || session.deviceId !== deviceId ||
      !(session.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
  return session.route;
}

function readAuthenticatedFriendResolutionRoute(mailbox, { profileId, deviceId }, operation) {
  const session = authenticated.get(mailbox);
  const scope = operation === 'send' ? friendRequestScopes.receive
    : operation === 'receive' ? friendRequestScopes.submit : 0;
  if (!session?.supportsFriendResolution || session.signal.aborted || session.profileId !== profileId ||
      session.deviceId !== deviceId || !scope || !(session.scopes & scope)) throw mailboxError('DENIED');
  return session.route;
}

function senderAddress(input) {
  const { senderId, senderDeviceId, envelopeId } = input ?? {};
  if (![senderId, senderDeviceId, envelopeId].every(value => hex(value))) throw mailboxError('INVALID');
  return { senderId, senderDeviceId, envelopeId };
}

function outgoingEnvelope(input) {
  const { recipientId, recipientDeviceId, envelopeId, expiresAtMs, ciphertext } = input ?? {};
  if (![recipientId, recipientDeviceId, envelopeId].every(value => hex(value)) || !timestamp(expiresAtMs)
      || !Buffer.isBuffer(ciphertext) || !ciphertext.length || ciphertext.length > maxCiphertextBytes) throw mailboxError('INVALID');
  return { recipientId, recipientDeviceId, envelopeId, expiresAtMs, ciphertext: ciphertext.toString('base64') };
}

// Node's HTTP parser provides HTTP/1.1 framing. The agent owns exactly this
// one already connected socket. A miss in the keep-alive pool ends the session.
class MailboxAgent extends https.Agent {
  #socket;
  #used = false;

  constructor(socket) {
    super({ keepAlive: true, maxSockets: 1, maxTotalSockets: 1, maxFreeSockets: 1 });
    this.#socket = socket;
  }

  createConnection(_options, callback) {
    if (this.#used || this.#socket.destroyed || !this.#socket.writable) {
      queueMicrotask(() => callback(mailboxError('CLOSED')));
      return undefined;
    }
    this.#used = true;
    return this.#socket;
  }
}

function mailboxRateLimitedOperation(op) {
  return ['begin', 'finish', 'submitFriend', 'submitDeviceFriend', 'claimPreKey', 'claimConsentPreKey',
    'claimOwnDeviceSyncPreKey', 'joinRouteCandidateConsent', 'issueOpaqueFriendCapability',
    'issueOpaqueFriendControlCapability',
    'submitOpaqueFriendEvent'].includes(op);
}

function readMailboxResponse(response, socket, maxBytes, resolve, reject, allowBusy = false,
  allowUnavailable = false) {
  response.once('aborted', () => reject(mailboxError('CLOSED')));
  response.once('error', () => reject(mailboxError('CLOSED')));
  const length = response.headers['content-length'];
  const contentType = response.headers['content-type'];
  const contentEncoding = response.headers['content-encoding'];
  const lifecyclePause = allowUnavailable && response.statusCode === 503 &&
    contentType === 'text/plain; charset=utf-8' && length === '18';
  if (response.socket !== socket || response.httpVersion !== '1.1'
    || (response.statusCode !== 200 && response.statusCode !== 403 &&
      !((allowBusy || allowUnavailable) && response.statusCode === 503))
    || typeof length !== 'string' || !/^[1-9][0-9]{0,8}$/.test(length) || Number(length) > maxBytes
    || typeof contentType !== 'string' || (!lifecyclePause && !/^application\/json(?:\s*;|$)/i.test(contentType))
    || (contentEncoding && contentEncoding !== 'identity') || response.headers['transfer-encoding']) {
    reject(mailboxError('PROTOCOL'));
    return;
  }
  const chunks = [];
  const declared = Number(length);
  let total = 0;
  response.on('data', chunk => {
    total += chunk.length;
    if (total > declared || total > maxBytes) reject(mailboxError('PROTOCOL'));
    else chunks.push(chunk);
  });
  response.once('end', () => {
    if (!response.complete || total !== declared) {
      reject(mailboxError('CLOSED'));
      return;
    }
    try {
      if (lifecyclePause) {
        reject(Buffer.concat(chunks, total).equals(Buffer.from('relay unavailable\n'))
          ? mailboxError('UNAVAILABLE') : mailboxError('PROTOCOL'));
        return;
      }
      const text = utf8.decode(Buffer.concat(chunks, total));
      const reply = JSON.parse(text);
      // The private Go endpoint sends compact JSON with ASCII-only values.
      // This round trip rejects duplicate fields which JSON.parse would hide.
      if (JSON.stringify(reply) !== text) throw mailboxError('PROTOCOL');
      if (response.statusCode === 403) {
        reject(isShape(reply, ['error']) && reply.error === 'denied' ? mailboxError('DENIED') : mailboxError('PROTOCOL'));
        return;
      }
      if (response.statusCode === 503) {
        // A pinned Relay can pause operations while its Host authority is
        // refreshed. This is not a successful authorization or a local queue
        // capacity signal; callers must retain their exact protected intent.
        reject(isShape(reply, ['error']) && reply.error === 'unavailable'
          ? mailboxError(allowUnavailable ? 'UNAVAILABLE' : 'BUSY') : mailboxError('PROTOCOL'));
        return;
      }
      resolve(reply);
    } catch {
      reject(mailboxError('PROTOCOL'));
    }
  });
}

function readAttachmentFraming(response, socket, contentType) {
  const headers = response.headersDistinct;
  const length = headers['content-length'];
  const type = headers['content-type'];
  if (response.socket !== socket || response.httpVersion !== '1.1'
      || (response.statusCode !== 200 && response.statusCode !== 403 && response.statusCode !== 503)
      || length?.length !== 1 || !/^[1-9][0-9]{0,15}$/.test(length[0]) || !Number.isSafeInteger(Number(length[0]))
      || type?.length !== 1 || type[0] !== (response.statusCode === 200 ? contentType : 'application/json')
      || headers['content-encoding'] || headers['transfer-encoding'] || headers.trailer) {
    throw mailboxError('PROTOCOL');
  }
  return Number(length[0]);
}

async function receiveAttachmentBytes(response, declared, { ciphertextBytes, offset, consume }, transferSignal) {
  const sizes = response.headersDistinct['pawtalk-attachment-size'];
  const offsets = response.headersDistinct['pawtalk-attachment-offset'];
  if (sizes?.length !== 1 || sizes[0] !== String(ciphertextBytes) || offsets?.length !== 1 || offsets[0] !== String(offset)
      || declared !== ciphertextBytes - offset) throw mailboxError('PROTOCOL');
  let receivedBytes = 0;
  for await (const chunk of response) {
    if (chunk.length > declared - receivedBytes) throw mailboxError('PROTOCOL');
    for (let start = 0; start < chunk.length; start += attachmentChunkBytes) {
      if (transferSignal.aborted) throw mailboxError('CLOSED');
      try {
        await consume(chunk.subarray(start, start + attachmentChunkBytes), transferSignal);
      } catch {
        // Only an authenticated HTTP response can report a Relay denial or busy state.
        throw mailboxError('CLOSED');
      }
    }
    receivedBytes += chunk.length;
  }
  if (transferSignal.aborted || !response.complete || receivedBytes !== declared) throw mailboxError('CLOSED');
  return { ciphertextBytes, offset, receivedBytes };
}

async function writeAttachmentBytes(request, { source, ciphertextBytes }, transferSignal) {
  let received = 0;
  let lastByte;
  for await (const chunk of addAbortSignal(transferSignal, source)) {
    if (!Buffer.isBuffer(chunk) || chunk.length > ciphertextBytes - received) throw mailboxError('INVALID');
    if (!chunk.length) continue;
    received += chunk.length;
    let part = chunk;
    // Confirm the source ends at its declared length before the relay can
    // receive a complete upload and publish it.
    if (received === ciphertextBytes) {
      lastByte = chunk.at(-1);
      part = chunk.subarray(0, -1);
    }
    for (let start = 0; start < part.length; start += attachmentChunkBytes) {
      if (transferSignal.aborted) throw mailboxError('CLOSED');
      await new Promise((resolve, reject) =>
        request.write(part.subarray(start, start + attachmentChunkBytes), error => error ? reject(error) : resolve()));
    }
  }
  if (received !== ciphertextBytes || lastByte === undefined) throw mailboxError('INVALID');
  if (transferSignal.aborted) throw mailboxError('CLOSED');
  request.end(Buffer.of(lastByte));
}

function mailboxTarget(origin, selected) {
  try {
    const target = new URL(origin);
    if (typeof origin !== 'string' || target.protocol !== 'https:' || target.username || target.password || target.pathname !== '/'
        || target.search || target.hash || !hex(selected.fingerprint) || !claimFields.every(field => hex(selected[field]))) {
      throw mailboxError('INVALID');
    }
    return target;
  } catch {
    throw mailboxError('INVALID');
  }
}

async function openPinnedMailboxSocket(origin, target, selected, signal, openTLS) {
  if (signal?.aborted) throw mailboxError('CLOSED');
  let socket;
  try {
    const opened = await openTLS(origin, selected.fingerprint, { signal });
    socket = opened.socket;
    assertRelayTLSPin(socket, selected.fingerprint);
    if (signal?.aborted || opened.origin !== target.origin || socket.getProtocol() !== 'TLSv1.3'
      || (socket.alpnProtocol && socket.alpnProtocol !== 'http/1.1')) throw mailboxError('CLOSED');
    return socket;
  } catch {
    socket?.destroy?.();
    throw mailboxError('CLOSED');
  }
}

async function guardedSend(run, beforeSend, withSend, requireLive) {
  requireLive();
  if (!withSend) {
    if (beforeSend) await beforeSend();
    requireLive();
    return run();
  }
  // Release local read fences after handoff and before awaiting remote I/O.
  let response;
  let handoffOpen = true;
  try {
    await withSend(() => {
      if (!handoffOpen || response) throw mailboxError('INVALID');
      requireLive();
      response = run();
      response.catch(() => {});
    });
  } catch (error) {
    handoffOpen = false;
    if (response) await response.catch(() => {});
    throw error;
  } finally {
    handoffOpen = false;
  }
  if (!response) throw mailboxError('INVALID');
  return response;
}

// Publication uses a dedicated pinned socket and needs no mailbox credential.
// The protected caller must supply the grant and recheck local authority at handoff.
async function publishRelayRoster({ origin, expected, grantId, roster, ancestors, signPublication, withSend, signal,
  openTLS = openAutomaticRelayTLS, clock = Date.now }) {
  const selected = Object.freeze({ ...expected });
  const target = mailboxTarget(origin, selected);
  const proof = rosterPublicationWire(roster);
  if (!proof || proof.approval.writerDevice !== selected.deviceId || !validRelayPublicationGrant(grantId) ||
      typeof signPublication !== 'function' || typeof withSend !== 'function' || typeof openTLS !== 'function' ||
      typeof clock !== 'function' || (signal !== undefined && !(signal instanceof AbortSignal))) throw mailboxError('INVALID');
  let path;
  if (ancestors !== undefined) {
    if (!Array.isArray(ancestors) || ancestors.length < 1 || ancestors.length >= maximumRosterChainProofs) throw mailboxError('INVALID');
    path = Array.from(ancestors, (entry, index) => {
      const supplied = rosterPublicationWire(entry);
      if (supplied?.root !== proof.root || supplied.record.revision !== proof.record.revision - ancestors.length + index ||
          Buffer.byteLength(JSON.stringify(supplied)) > maxRosterProofBytes) throw mailboxError('INVALID');
      return supplied;
    });
  }

  const timeout = AbortSignal.timeout(requestTimeoutMs);
  const operation = signal ? AbortSignal.any([signal, timeout]) : timeout;
  function requireLive() {
    if (operation.aborted) throw mailboxError('CLOSED');
    const now = clock();
    if (!timestamp(now) || now >= proof.record.expiresAtMs) throw mailboxError('DENIED');
  }
  requireLive();
  const socket = await openPinnedMailboxSocket(origin, target, selected, operation, openTLS);
  const agent = new MailboxAgent(socket);
  // Own any socket error that occurs before Node HTTP attaches its listener.
  socket.on('error', () => socket.destroy());
  try {
    const signature = await signPublication({ socket, expected: selected, grantId, roster: proof, signal: operation });
    if (!base64url(signature, 64)) throw mailboxError('DENIED');
    const body = Buffer.from(JSON.stringify({ op: 'publishRoster', grantId, roster: proof, signature, ...(path && { ancestors: path }) }));
    const limit = path ? maximumRosterChainProofs * maxRosterProofBytes + 530 : maxRosterProofBytes + 512;
    if (body.length > limit) throw mailboxError('INVALID');
    const headers = { 'Content-Type': 'application/json', 'Content-Length': String(body.length) };
    const reply = await guardedSend(() => new Promise((resolve, reject) => {
      const request = https.request(new URL(endpoint, target), {
        method: 'POST', agent, headers, maxHeaderSize: 8192, signal: operation,
      }, response => readMailboxResponse(response, socket, maxControlBytes, resolve, reject, true));
      request.once('socket', actual => {
        if (actual !== socket) request.destroy(mailboxError('CLOSED'));
      });
      request.once('upgrade', () => reject(mailboxError('PROTOCOL')));
      request.once('error', error => reject(mailboxError(error.code?.startsWith('HPE_') ? 'PROTOCOL' : 'CLOSED')));
      request.end(body);
    }), undefined, withSend, requireLive);
    requireLive();
    if (isShape(reply, ['decision']) && reply.decision === 'quarantined') return Object.freeze(reply);
    if (!path && isShape(reply, ['decision', 'rosterHead', 'revision']) && reply.decision === 'ancestry-required' &&
        hex(reply.rosterHead) && timestamp(reply.revision) && proof.record.revision - reply.revision >= 2) return Object.freeze(reply);
    if (!isShape(reply, ['decision', 'rosterHead']) || !['accepted', 'unchanged'].includes(reply.decision) ||
        reply.rosterHead !== selected.rosterHead) throw mailboxError('PROTOCOL');
    return Object.freeze(reply);
  } finally {
    agent.destroy();
    socket.destroy();
  }
}

// Trusted main-process callers choose the verified route, exact local device
// and roster. The credential is private to this socket and lives in memory.
async function openRelayMailbox({ origin, expected, signChallenge, signal, openTLS = openAutomaticRelayTLS, withHandshakeSend }) {
  const selected = Object.freeze({ ...expected });
  const target = mailboxTarget(origin, selected);
  if (!Number.isInteger(selected.scopes) || selected.scopes < 1 || selected.scopes > 15
      || typeof signChallenge !== 'function' || typeof openTLS !== 'function'
      || (withHandshakeSend !== undefined && typeof withHandshakeSend !== 'function')) throw mailboxError('INVALID');
  const socket = await openPinnedMailboxSocket(origin, target, selected, signal, openTLS);
  const agent = new MailboxAgent(socket);
  const lifetime = new AbortController();
  const url = new URL(endpoint, target);
  let credential;
  // Older Relays do not announce a credential lifetime. Rotate those sessions
  // conservatively; the current Relay supplies its exact issued lifetime.
  let refreshAt = performance.now() + 20_000;
  let sessionRefreshDelayMs = 20_000;
  let storageClass;
  let supportsFriendRosterChain = false;
  let supportsFriendTarget = false;
  let supportsFriendResolution = false;
  let supportsPreacceptEvents = false;
  let supportsPreacceptControl = false;
  let supportsDecisionHead = false;
  let supportsDecisionHost = false;
  let supportsDecisionV7Transfer = false;
  let supportsDecisionV7HolderLease = false;
  let supportsDecisionV8SubmitObservation = false;
  let supportsDirectConsent = false;
  let supportsDirectConsentTTL = false;
  let supportsClosureControl = false;
  let supportsTemporaryOwnDeviceConsent = false;
  let supportsDirectConsentIssue = false;
  let supportsRouteCandidateConsent = false;
  let supportsDirectConsentRefresh = false;
  let supportsDirectConsentRefreshRoster = false;
  let supportsDirectConsentRefreshCompletion = false;
  let supportsSiblingConsent = false;
  let supportsTemporarySiblingRoster = false;
  let supportsTemporarySiblingReactivation = false;
  let supportsAlternateConsent = false;
  let supportsAlternateConsentLookup = false;
  let supportsAlternateConsentRoster = false;
  let supportsConsentSignalIdentity = false;
  let supportsReadReceiptCapability = false;
  let supportsFileGalleryCapability = false;
  let supportsFilePreviewCapability = false;
  let supportsStandbyCapability = false;
  let supportsConsentPreKey = false;
  let supportsConsentReceiptRecovery = false;
  let supportsRefreshedConsentReceipt = false;
  let supportsTemporarySiblingReceipt = false;
  let supportsAttachments = false;
  let supportsAttachmentResume = false;
  let supportsAttachmentReferences = false;
  let supportsSessionRelease = false;
  let tail = Promise.resolve();
  let pending = 0;
  let retiring = false;
  let releasePromise;

  function close() {
    if (lifetime.signal.aborted) return;
    lifetime.abort();
    credential = undefined;
    signal?.removeEventListener('abort', close);
    agent.destroy();
    socket.destroy();
  }

  socket.on('error', close);
  socket.once('end', close);
  socket.once('close', close);
  signal?.addEventListener('abort', close, { once: true });

  async function exchange(payload, parse, maxBytes = maxControlBytes, authorize = true, operationSignal) {
    if (authorize && performance.now() >= refreshAt) close();
    if (lifetime.signal.aborted || !socket.writable || (authorize && !credential)) throw mailboxError('CLOSED');
    const body = Buffer.from(JSON.stringify(payload), 'utf8');
    const limit = payload.op === 'submitWithAttachments' ? maxAttachedMessageWireBytes : maxWireBytes;
    if (body.length > limit) throw mailboxError('INVALID');
    const headers = { 'Content-Type': 'application/json', 'Content-Length': String(body.length) };
    if (authorize) headers.Authorization = 'Bearer ' + credential;
    const finishUpload = payload.op === 'finishAttachmentUpload';
    const attachmentControl = finishUpload || payload.op === 'attachmentUploadOffset';
    const submission = authorize && ((
      ['submit', 'submitWithAttachments', 'reserveAttachment', 'reserveAttachmentV2'].includes(payload.op) &&
      (selected.scopes & directScopes.send) !== 0
    ) || (payload.op === 'submitFriendResolution' && (selected.scopes & friendRequestScopes.receive) !== 0) ||
    (payload.op === 'submitOpaqueFriendEvent' && (selected.scopes & friendRequestScopes.submit) !== 0));
    const allowBusy = attachmentControl || submission || mailboxRateLimitedOperation(payload.op);
    let consentPreKeyExpired;
    try {
      const reply = await new Promise((resolve, reject) => {
        const signals = [lifetime.signal, AbortSignal.timeout(finishUpload ? transferTimeoutMs : requestTimeoutMs)];
        if (operationSignal) signals.push(operationSignal);
        const requestSignal = AbortSignal.any(signals);
        const request = https.request(url, {
          method: 'POST', agent, headers, maxHeaderSize: 8192,
          signal: requestSignal,
        }, response => {
          if (payload.op === 'claimConsentPreKey') {
            consentPreKeyExpired = response.headersDistinct['pawtalk-consent-prekey-expired'];
          }
          if (payload.op === 'finish') {
            const maxAge = response.headersDistinct['pawtalk-relay-session-max-age-ms'];
            if (maxAge !== undefined) {
              if (maxAge.length !== 1 || !/^[1-9][0-9]{0,5}$/.test(maxAge[0]) ||
                  Number(maxAge[0]) > 300_000) {
                reject(mailboxError('PROTOCOL'));
                return;
              }
              sessionRefreshDelayMs = Math.max(0, Math.min(Number(maxAge[0]) - 5_000, 60_000));
            }
            const storage = response.headersDistinct['pawtalk-relay-storage'];
            if (storage?.length === 1 && (storage[0] === 'volatile' || storage[0] === 'persistent')) storageClass = storage[0];
            const release = response.headersDistinct['pawtalk-relay-session-release'];
            supportsSessionRelease = release?.length === 1 && release[0] === '1';
            supportsFriendRosterChain = response.headers['pawtalk-friend-roster-chain'] === '1';
            const friendTarget = response.headersDistinct['pawtalk-friend-target'];
            supportsFriendTarget = friendTarget?.length === 1 && friendTarget[0] === '1';
            supportsFriendResolution = response.headers['pawtalk-friend-resolution'] === '1';
            supportsPreacceptEvents = storageClass === 'persistent' &&
              response.headersDistinct['pawtalk-preaccept-events']?.length === 1 &&
              response.headersDistinct['pawtalk-preaccept-events'][0] === '1';
            supportsPreacceptControl = supportsPreacceptEvents &&
              response.headersDistinct['pawtalk-preaccept-control']?.length === 1 &&
              response.headersDistinct['pawtalk-preaccept-control'][0] === '1';
            supportsDecisionHead = supportsPreacceptControl &&
              response.headersDistinct['pawtalk-decision-head']?.length === 1 &&
              response.headersDistinct['pawtalk-decision-head'][0] === '1';
            supportsDecisionHost = supportsDecisionHead &&
              response.headersDistinct['pawtalk-friend-decision-host-observe']?.length === 1 &&
              response.headersDistinct['pawtalk-friend-decision-host-observe'][0] === '1';
            supportsDecisionV7Transfer = supportsDecisionHost &&
              response.headersDistinct['pawtalk-friend-decision-v7-transfer']?.length === 1 &&
              response.headersDistinct['pawtalk-friend-decision-v7-transfer'][0] === '1';
            supportsDecisionV7HolderLease = storageClass === 'persistent' &&
              response.headersDistinct['pawtalk-friend-decision-v7-holder-lease']?.length === 1 &&
              response.headersDistinct['pawtalk-friend-decision-v7-holder-lease'][0] === '1';
            supportsDecisionV8SubmitObservation = supportsDecisionV7HolderLease &&
              response.headersDistinct['pawtalk-friend-decision-host-observe']?.length === 1 &&
              response.headersDistinct['pawtalk-friend-decision-host-observe'][0] === '1';
            const consent = response.headersDistinct['pawtalk-direct-consent'];
            supportsDirectConsent = consent?.length === 1 && consent[0] === '1';
            const consentTTL = response.headersDistinct['pawtalk-direct-consent-ttl'];
            supportsDirectConsentTTL = supportsDirectConsent && consentTTL?.length === 1 && consentTTL[0] === '2';
            supportsClosureControl = response.headersDistinct['pawtalk-closure-control']?.length === 1 &&
              response.headersDistinct['pawtalk-closure-control'][0] === '1';
            const temporaryOwnDevice = response.headersDistinct['pawtalk-temporary-own-device-consent'];
            supportsTemporaryOwnDeviceConsent = storageClass === 'volatile' &&
              (selected.scopes & directConsentScopes) === directConsentScopes &&
              temporaryOwnDevice?.length === 1 && temporaryOwnDevice[0] === '1';
            const consentIssue = response.headersDistinct['pawtalk-direct-consent-issue'];
            supportsDirectConsentIssue = supportsDirectConsent && consentIssue?.length === 1 && consentIssue[0] === '1';
            const candidateConsent = response.headersDistinct['pawtalk-route-candidate-consent'];
            supportsRouteCandidateConsent = supportsDirectConsentIssue && candidateConsent?.length === 1 && candidateConsent[0] === '1';
            const consentRefresh = response.headersDistinct['pawtalk-direct-consent-refresh'];
            supportsDirectConsentRefresh = supportsDirectConsentIssue && consentRefresh?.length === 1 && consentRefresh[0] === '1';
            const refreshCompletion = response.headersDistinct['pawtalk-direct-consent-refresh-completion'];
            supportsDirectConsentRefreshCompletion = supportsDirectConsentRefresh && refreshCompletion?.length === 1 &&
              refreshCompletion[0] === '1';
            const refreshRoster = response.headersDistinct['pawtalk-direct-consent-refresh-roster'];
            supportsDirectConsentRefreshRoster = supportsDirectConsentRefresh && refreshRoster?.length === 1 && refreshRoster[0] === '1';
            const siblingConsent = response.headersDistinct['pawtalk-sibling-consent'];
            supportsSiblingConsent = supportsDirectConsentIssue && siblingConsent?.length === 1 && siblingConsent[0] === '1';
            const temporarySiblingRoster = response.headersDistinct['pawtalk-temporary-sibling-roster'];
            supportsTemporarySiblingRoster = supportsSiblingConsent && storageClass === 'volatile' &&
              temporarySiblingRoster?.length === 1 && temporarySiblingRoster[0] === '1';
            const alternateConsent = response.headersDistinct['pawtalk-alternate-consent'];
            supportsAlternateConsent = supportsSiblingConsent && alternateConsent?.length === 1 && alternateConsent[0] === '1';
            const alternateLookup = response.headersDistinct['pawtalk-alternate-consent-lookup'];
            supportsAlternateConsentLookup = supportsAlternateConsent && alternateLookup?.length === 1 && alternateLookup[0] === '1';
            const alternateRoster = response.headersDistinct['pawtalk-alternate-consent-roster'];
            supportsAlternateConsentRoster = supportsAlternateConsent && alternateRoster?.length === 1 && alternateRoster[0] === '1';
            const consentIdentity = response.headersDistinct['pawtalk-consent-signal-identity'];
            supportsConsentSignalIdentity = supportsDirectConsent && consentIdentity?.length === 1 && consentIdentity[0] === '1';
            const readReceipt = response.headersDistinct['pawtalk-read-receipt-capability'];
            supportsReadReceiptCapability = supportsDirectConsent && readReceipt?.length === 1 && readReceipt[0] === '1';
            const standby = response.headersDistinct['pawtalk-standby-capability'];
            supportsStandbyCapability = supportsDirectConsentIssue && supportsConsentSignalIdentity &&
              standby?.length === 1 && standby[0] === '1';
            const consentPreKey = response.headersDistinct['pawtalk-consent-prekey'];
            supportsConsentPreKey = supportsConsentSignalIdentity && consentPreKey?.length === 1 && consentPreKey[0] === '1';
            const temporarySiblingReactivation = response.headersDistinct['pawtalk-temporary-sibling-reactivation'];
            supportsTemporarySiblingReactivation = supportsTemporarySiblingRoster && supportsConsentPreKey &&
              temporarySiblingReactivation?.length === 1 && temporarySiblingReactivation[0] === '1';
            const receiptRecovery = response.headersDistinct['pawtalk-consent-receipt'];
            supportsConsentReceiptRecovery = supportsSiblingConsent && supportsConsentPreKey &&
              receiptRecovery?.length === 1 && receiptRecovery[0] === '1';
            const refreshedReceipt = response.headersDistinct['pawtalk-refreshed-consent-receipt'];
            supportsRefreshedConsentReceipt = supportsConsentReceiptRecovery && supportsDirectConsentRefresh &&
              refreshedReceipt?.length === 1 && refreshedReceipt[0] === '1';
            const temporarySiblingReceipt = response.headersDistinct['pawtalk-temporary-sibling-receipt'];
            supportsTemporarySiblingReceipt = supportsConsentReceiptRecovery && supportsTemporarySiblingRoster &&
              temporarySiblingReceipt?.length === 1 && temporarySiblingReceipt[0] === '1';
            supportsAttachments = response.headers['pawtalk-attachments'] === '1';
            const resume = response.headersDistinct['pawtalk-attachment-resume'];
            supportsAttachmentResume = supportsAttachments && resume?.length === 1 && resume[0] === '1';
            const references = response.headersDistinct['pawtalk-attachment-references'];
            supportsAttachmentReferences = supportsAttachments && references?.length === 1 && references[0] === '1';
            const gallery = response.headersDistinct['pawtalk-file-gallery-capability'];
            supportsFileGalleryCapability = supportsConsentSignalIdentity && supportsAttachmentResume && supportsAttachmentReferences &&
              gallery?.length === 1 && gallery[0] === '1';
            const preview = response.headersDistinct['pawtalk-file-preview-capability'];
            supportsFilePreviewCapability = supportsFileGalleryCapability && preview?.length === 1 && preview[0] === '1';
          }
          readMailboxResponse(response, socket, maxBytes, resolve, reject, allowBusy,
            payload.op === 'begin' || payload.op === 'finish');
        });
        request.once('socket', actual => {
          if (actual !== socket) request.destroy(mailboxError('CLOSED'));
        });
        request.once('upgrade', () => reject(mailboxError('PROTOCOL')));
        request.once('error', error => {
          const failure = mailboxError(error.code?.startsWith('HPE_') ? 'PROTOCOL' : 'CLOSED');
          if (error?.name === 'AbortError' && operationSignal?.aborted &&
              operationSignal.reason?.name === 'TimeoutError' && requestSignal.reason === operationSignal.reason) {
            failure.operationTimedOut = true;
          }
          reject(failure);
        });
        request.end(body);
      });
      return parse(reply, consentPreKeyExpired);
    } catch (error) {
      if (error?.code !== 'DM_RELAY_MAILBOX_DENIED' && !(allowBusy && error?.code === 'DM_RELAY_MAILBOX_BUSY')) close();
      throw typeof error?.code === 'string' && error.code.startsWith('DM_RELAY_MAILBOX_') ? error : mailboxError('PROTOCOL');
    }
  }

  async function exchangeAttachment(upload, download, operationSignal, sendBody) {
    if (performance.now() >= refreshAt) close();
    if (lifetime.signal.aborted || !socket.writable || !credential) throw mailboxError('CLOSED');
    if (upload?.source.destroyed || (upload && Readable.isDisturbed(upload.source))) throw mailboxError('INVALID');
    const deadline = new AbortController();
    const timer = setTimeout(() => deadline.abort(), transferTimeoutMs).unref();
    const signals = [lifetime.signal, deadline.signal];
    if (operationSignal) signals.push(operationSignal);
    const transferSignal = AbortSignal.any(signals);
    const headers = { Authorization: 'Bearer ' + credential };
    const chunk = upload?.offset !== undefined;
    let body;
    if (upload) {
      headers['Content-Type'] = 'application/octet-stream';
      headers['Content-Length'] = String(upload.ciphertextBytes);
      headers['PawTalk-Attachment-Id'] = upload.objectId;
      if (chunk) headers['PawTalk-Attachment-Offset'] = String(upload.offset);
      headers.Expect = '100-continue';
    } else {
      const { objectId, senderId, senderDeviceId, envelopeId, offset } = download;
      body = Buffer.from(JSON.stringify({ op: 'fetchAttachment', objectId, senderId, senderDeviceId, envelopeId, offset }), 'utf8');
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = String(body.length);
    }
    let onAbort;
    try {
      return await new Promise((resolve, reject) => {
        let uploadTask;
        let responseStarted = false;
        onAbort = () => reject(mailboxError('CLOSED'));
        transferSignal.addEventListener('abort', onAbort, { once: true });
        const request = https.request(url, {
          method: chunk ? 'PATCH' : upload ? 'PUT' : 'POST', agent, headers, maxHeaderSize: 8192, signal: transferSignal,
        }, response => {
          responseStarted = true;
          async function receive() {
            const declared = readAttachmentFraming(response, socket, upload ? 'application/json' : 'application/octet-stream');
            if (!upload && response.statusCode === 200) return receiveAttachmentBytes(response, declared, download, transferSignal);
            const connection = response.headersDistinct.connection;
            if (upload && (!uploadTask || response.statusCode !== 200) &&
                (connection?.length !== 1 || connection[0].toLowerCase() !== 'close')) {
              throw mailboxError('PROTOCOL');
            }
            if (chunk && !uploadTask && response.statusCode === 200) throw mailboxError('PROTOCOL');
            const reply = await new Promise((accept, deny) =>
              readMailboxResponse(response, socket, maxControlBytes, accept, deny, true));
            const result = chunk ? attachmentUploadProgressFrom(reply, upload.objectId, upload.totalBytes)
              : attachmentReservationFrom(reply);
            const expectedState = chunk ? 'reserved' : 'published';
            if (result.objectId !== upload.objectId || result.state !== expectedState
                || (chunk && result.offset !== upload.offset + upload.ciphertextBytes)) throw mailboxError('PROTOCOL');
            if (uploadTask) await uploadTask;
            return result;
          }
          // Malformed or interrupted streams must not get a second request
          // on the credential's socket.
          response.once('error', () => reject(mailboxError('CLOSED')));
          receive().then(resolve, reject);
        });
        request.once('socket', actual => {
          if (actual !== socket) request.destroy(mailboxError('CLOSED'));
        });
        request.once('upgrade', () => reject(mailboxError('PROTOCOL')));
        request.once('error', error => {
          reject(mailboxError(error.code?.startsWith('HPE_') ? 'PROTOCOL' : 'CLOSED'));
        });
        if (upload) {
          request.on('continue', () => {
            if (uploadTask || responseStarted) {
              reject(mailboxError('PROTOCOL'));
              return;
            }
            // Headers and body have separate handoffs. A delayed 100 can
            // arrive after membership, device or foreground authorization ends.
            uploadTask = sendBody(() => writeAttachmentBytes(request, upload, transferSignal), () => {
              if (responseStarted || transferSignal.aborted) throw mailboxError('CLOSED');
            });
            uploadTask.catch(reject);
          });
          request.flushHeaders();
        } else {
          request.end(body);
        }
      });
    } catch (error) {
      if (upload || (error?.code !== 'DM_RELAY_MAILBOX_DENIED' && error?.code !== 'DM_RELAY_MAILBOX_BUSY')) close();
      throw typeof error?.code === 'string' && error.code.startsWith('DM_RELAY_MAILBOX_') ? error : mailboxError('CLOSED');
    } finally {
      clearTimeout(timer);
      transferSignal.removeEventListener('abort', onAbort);
    }
  }

  function serial(build, parse, maxBytes, ...guard) {
    return queueOperation(() => {
      const payload = build();
      return operationSignal => exchange(payload, parse, maxBytes, true, operationSignal);
    }, ...guard);
  }

  function queueOperation(prepare, beforeSend, operationSignal, withSend) {
    if (operationSignal !== undefined && !(operationSignal instanceof AbortSignal)) throw mailboxError('INVALID');
    if (retiring || lifetime.signal.aborted || operationSignal?.aborted) throw mailboxError('CLOSED');
    if (pending >= maxPendingCalls) throw mailboxError('BUSY');
    const run = prepare();
    pending++;
    // The guard runs after earlier operations, immediately before the
    // authenticated write. A local revocation does not poison the connection.
    const current = tail.then(() => guardedSend(() => run(operationSignal), beforeSend, withSend, () => {
      if (performance.now() >= refreshAt) close();
      if (lifetime.signal.aborted || operationSignal?.aborted) throw mailboxError('CLOSED');
    })).finally(() => { pending--; });
    tail = current.catch(() => {});
    return current;
  }

  function release() {
    if (releasePromise) return releasePromise;
    retiring = true;
    releasePromise = (async () => {
      try {
        // Earlier operations have exclusive use of this TLS-bound bearer.
        await tail;
        if (!supportsSessionRelease || lifetime.signal.aborted) return false;
        return await exchange({ op: 'releaseSession' }, reply => {
          if (!isShape(reply, ['released']) || reply.released !== true) throw mailboxError('PROTOCOL');
          return true;
        });
      } catch {
        // Older or unreachable Relays retain the credential only until TTL.
        return false;
      } finally {
        close();
      }
    })();
    return releasePromise;
  }

  function exchangeHandshake(payload, parse) {
    return guardedSend(() => exchange(payload, parse, maxControlBytes, false), undefined, withHandshakeSend, () => {
      if (lifetime.signal.aborted) throw mailboxError('CLOSED');
    });
  }

  try {
    const challenge = await exchangeHandshake({ op: 'begin', profileId: selected.profileId, deviceId: selected.deviceId,
      rosterHead: selected.rosterHead, scopes: selected.scopes }, reply => challengeFrom(reply, selected));
    const proof = await signChallenge({ socket, expected: selected, challenge });
    if (!isShape(proof, ['nonce', 'signature']) || proof.nonce !== challenge.nonce || !base64url(proof.signature, 64)) {
      throw mailboxError('PROTOCOL');
    }
    credential = await exchangeHandshake({ op: 'finish', nonce: proof.nonce, signature: proof.signature }, credentialFrom);
    refreshAt = performance.now() + sessionRefreshDelayMs;
    if (lifetime.signal.aborted) throw mailboxError('CLOSED');
  } catch (error) {
    close();
    throw typeof error?.code === 'string' && error.code.startsWith('DM_RELAY_MAILBOX_') ? error : mailboxError('PROTOCOL');
  }

  function sendGuard(guard) {
    if (guard != null && typeof guard !== 'function' && (typeof guard !== 'object' || Array.isArray(guard) ||
        Reflect.ownKeys(guard).some(field => field !== 'beforeSend' && field !== 'withSend' && field !== 'signal'))) {
      throw mailboxError('INVALID');
    }
    const { beforeSend, withSend, signal } = typeof guard === 'function' ? { beforeSend: guard } : guard ?? {};
    if (!validSendGuards(beforeSend, withSend)) throw mailboxError('INVALID');
    return [beforeSend, signal, withSend];
  }

  function requireAttachmentResume() {
    if (!supportsAttachmentResume || !(selected.scopes & directScopes.send)) throw mailboxError('DENIED');
  }

  function queueAttachmentUpload(upload, guard) {
    const [beforeSend, signal, withSend] = sendGuard(guard);
    // The HTTP callback inherits the async context of the header handoff.
    // Enter the caller's context before reopening local authorization.
    const runOutsideHandoff = AsyncLocalStorage.snapshot();
    const sendBody = (run, requireLive) => runOutsideHandoff(guardedSend, run, beforeSend, withSend, requireLive);
    return queueOperation(() => operationSignal => exchangeAttachment(upload, null, operationSignal, sendBody),
      beforeSend, signal, withSend);
  }

  function attachmentUploadControl(op, input, guard) {
    requireAttachmentResume();
    const { objectId, ciphertextBytes } = input ?? {};
    if (!isShape(input, ['objectId', 'ciphertextBytes']) || !attachmentId(objectId) || !timestamp(ciphertextBytes)) {
      throw mailboxError('INVALID');
    }
    return serial(() => ({ op, objectId }), reply => {
      const progress = attachmentUploadProgressFrom(reply, objectId, ciphertextBytes);
      if (op === 'finishAttachmentUpload' && progress.state !== 'published') throw mailboxError('PROTOCOL');
      return progress;
    }, maxControlBytes, ...sendGuard(guard));
  }

  function reserveAttachment(op, input, guard, parse) {
    if (!supportsAttachments || !(selected.scopes & directScopes.send)) throw mailboxError('DENIED');
    const fields = ['requestId', 'recipientId', 'recipientDeviceId', 'envelopeId', 'expiresAtMs', 'ciphertextBytes', 'digest'];
    const bound = op === 'reserveAttachmentV2' && input != null && Object.hasOwn(input, 'routeRevision');
    if (!isShape(input, bound ? [...fields, 'routeRevision'] : fields)) {
      throw mailboxError('INVALID');
    }
    const { requestId, recipientId, recipientDeviceId, envelopeId, expiresAtMs, ciphertextBytes, digest, routeRevision } = input;
    if (!attachmentId(requestId) || ![recipientId, recipientDeviceId, envelopeId, digest].every(value => hex(value))
        || !timestamp(expiresAtMs) || !timestamp(ciphertextBytes) || (bound && !timestamp(routeRevision))) throw mailboxError('INVALID');
    return serial(() => ({ op, requestId, recipientId, recipientDeviceId, envelopeId, expiresAtMs,
      ciphertextBytes, digest, ...(bound && { routeRevision }) }), reply => {
      const reservation = parse(reply);
      if (bound && reservation.routeRevision !== routeRevision) throw mailboxError('PROTOCOL');
      return reservation;
    }, maxControlBytes, ...sendGuard(guard));
  }

  function directConsentControl(op, input, fields, guard, parse, includeRouteExpiry = false) {
    if (!supportsDirectConsent || (selected.scopes & directConsentScopes) !== directConsentScopes) throw mailboxError('DENIED');
    const shape = includeRouteExpiry ? [...fields, 'includeRouteExpiry'] : fields;
    if (!isShape(input, shape) || !fields.every(field => hex(input[field]))) throw mailboxError('INVALID');
    const [beforeSend, operationSignal, withSend] = sendGuard(guard);
    if (!withSend) throw mailboxError('INVALID');
    const payload = { op };
    for (const field of shape) payload[field] = input[field];
    return serial(() => payload, parse, maxControlBytes, beforeSend, operationSignal, withSend);
  }

  function temporaryOwnDeviceConsentControl(op, input, guard, readRequest, readReply) {
    if (!supportsTemporaryOwnDeviceConsent) throw mailboxError('DENIED');
    const body = readRequest(input);
    const [beforeSend, operationSignal, withSend] = sendGuard(guard);
    if (!body || body.peerDeviceId === selected.deviceId || !withSend) throw mailboxError('INVALID');
    return serial(() => ({ op, ...body }), reply => {
      const read = readReply(reply, body);
      if (!read) throw mailboxError('PROTOCOL');
      return read;
    }, maxControlBytes, beforeSend, operationSignal, withSend);
  }

  function directConsentOfferFrom(reply, includeRouteExpiry, includeRosterHeads = false) {
    const fields = ['digest', 'peerProfileId', 'peerDeviceId', 'challengeExpiresAtMs'];
    if (includeRouteExpiry) fields.push('routeExpiresAtMs');
    if (includeRosterHeads) fields.push('localRosterHead', 'peerRosterHead');
    if (!isShape(reply, fields) ||
        ![reply.digest, reply.peerProfileId, reply.peerDeviceId].every(value => hex(value)) ||
        reply.peerProfileId === selected.profileId || !timestamp(reply.challengeExpiresAtMs) ||
        (includeRouteExpiry && (!timestamp(reply.routeExpiresAtMs) || reply.routeExpiresAtMs <= reply.challengeExpiresAtMs)) ||
        (includeRosterHeads && (reply.localRosterHead !== selected.rosterHead || !hex(reply.peerRosterHead)))) {
      throw mailboxError('PROTOCOL');
    }
    return { digest: reply.digest, peerProfileId: reply.peerProfileId, peerDeviceId: reply.peerDeviceId,
      challengeExpiresAtMs: reply.challengeExpiresAtMs, ...(includeRouteExpiry && { routeExpiresAtMs: reply.routeExpiresAtMs }),
      ...(includeRosterHeads && { localRosterHead: reply.localRosterHead, peerRosterHead: reply.peerRosterHead }) };
  }

  function directConsentResultFrom(reply) {
    if (!isShape(reply, ['committed']) || typeof reply.committed !== 'boolean') throw mailboxError('PROTOCOL');
    return { committed: reply.committed };
  }

  function consentRosterControl(op, input, guard) {
    if ((selected.scopes & directConsentScopes) !== directConsentScopes) throw mailboxError('DENIED');
    if (!isShape(input, ['digest', 'knownRevision', 'knownHead'])) throw mailboxError('INVALID');
    const { digest, knownRevision, knownHead } = input;
    if (!hex(digest) || !timestamp(knownRevision) || !hex(knownHead)) throw mailboxError('INVALID');
    const [beforeSend, operationSignal, withSend] = sendGuard(guard);
    if (!withSend) throw mailboxError('INVALID');
    const payload = { op, digest, knownRevision, knownHead };
    return serial(() => payload, reply => consentRosterFrom(reply, payload), maxFriendTargetBytes,
      beforeSend, operationSignal, withSend);
  }

  function siblingConsentControl(op, input, guard, parse) {
    if (!supportsSiblingConsent || (selected.scopes & directConsentScopes) !== directConsentScopes) throw mailboxError('DENIED');
    const [beforeSend, operationSignal, withSend] = sendGuard(guard);
    if (!withSend) throw mailboxError('INVALID');
    return serial(() => ({ op, ...input }), parse, maxControlBytes, beforeSend, operationSignal, withSend);
  }

  function readReceiptCapabilityControl(payload, guard, parse) {
    const [beforeSend, operationSignal, withSend] = sendGuard(guard);
    if (!withSend) throw mailboxError('INVALID');
    return serial(() => payload, parse, maxReadReceiptCapabilityBytes, beforeSend, operationSignal, withSend);
  }

  function requireReadReceiptCapability() {
    if (!supportsReadReceiptCapability || (selected.scopes & directConsentScopes) !== directConsentScopes) throw mailboxError('DENIED');
  }

  function requireFileGalleryCapability() {
    if (!supportsFileGalleryCapability || (selected.scopes & directConsentScopes) !== directConsentScopes) throw mailboxError('DENIED');
  }

  function requireStandbyCapability(feature) {
    if (!isFriendsStandbyCapability(feature)) throw mailboxError('INVALID');
    if (!supportsStandbyCapability || (feature === friendsStandbyTextCapability && !supportsRouteCandidateConsent) ||
        (selected.scopes & directConsentScopes) !== directConsentScopes) throw mailboxError('DENIED');
  }

  function siblingOfferFrom(reply, requestedDeviceId) {
    if (isShape(reply, ['state', 'expiresAtMs']) && reply.state === 'pending' && timestamp(reply.expiresAtMs)) {
      return Object.freeze({ state: 'pending', expiresAtMs: reply.expiresAtMs });
    }
    if (!isShape(reply, ['state', 'digest', 'peerProfileId', 'peerDeviceId', 'challengeExpiresAtMs', 'routeExpiresAtMs']) ||
        reply.state !== 'ready' || ![reply.digest, reply.peerProfileId, reply.peerDeviceId].every(value => hex(value)) ||
        reply.peerProfileId === selected.profileId || (requestedDeviceId !== undefined && reply.peerDeviceId !== requestedDeviceId) ||
        !timestamp(reply.challengeExpiresAtMs) || !timestamp(reply.routeExpiresAtMs) ||
        reply.routeExpiresAtMs <= reply.challengeExpiresAtMs) throw mailboxError('PROTOCOL');
    return Object.freeze({ state: 'ready', digest: reply.digest, peerProfileId: reply.peerProfileId,
      peerDeviceId: reply.peerDeviceId, challengeExpiresAtMs: reply.challengeExpiresAtMs, routeExpiresAtMs: reply.routeExpiresAtMs });
  }

  function alternateOfferFrom(reply, requestedDeviceId) {
    if (reply?.state === 'pending') return siblingOfferFrom(reply);
    if (reply?.state !== 'ready') throw mailboxError('PROTOCOL');
    const { state, ...terms } = reply;
    const offer = directConsentOfferFrom(terms, true, true);
    if (requestedDeviceId !== undefined && offer.peerDeviceId !== requestedDeviceId) throw mailboxError('PROTOCOL');
    return Object.freeze({ state, ...offer });
  }

  function alternateRequestControl(op, input, guard) {
    if (!isShape(input, ['anchorDigest', 'attemptId', 'siblingDeviceId']) ||
        ![input.anchorDigest, input.attemptId, input.siblingDeviceId].every(value => hex(value))) throw mailboxError('INVALID');
    const { anchorDigest, attemptId, siblingDeviceId } = input;
    return siblingConsentControl(op, { anchorDigest, attemptId, siblingDeviceId }, guard, reply => {
      const offer = alternateOfferFrom(reply, siblingDeviceId);
      if (offer.digest === anchorDigest) throw mailboxError('PROTOCOL');
      return offer;
    });
  }

  function siblingInboxFrom(reply) {
    if (!isShape(reply, ['items']) || !Array.isArray(reply.items) || reply.items.length > maxPendingPageItems) throw mailboxError('PROTOCOL');
    const seen = new Set();
    const items = reply.items.map(item => {
      if (!isShape(item, ['attemptId', 'ticket', 'peerProfileId', 'peerDeviceId', 'expiresAtMs']) ||
          ![item.attemptId, item.ticket, item.peerProfileId, item.peerDeviceId].every(value => hex(value)) ||
          item.peerProfileId === selected.profileId || !timestamp(item.expiresAtMs)) throw mailboxError('PROTOCOL');
      const key = item.attemptId + item.ticket;
      if (seen.has(key)) throw mailboxError('PROTOCOL');
      seen.add(key);
      return Object.freeze({ attemptId: item.attemptId, ticket: item.ticket, peerProfileId: item.peerProfileId,
        peerDeviceId: item.peerDeviceId, expiresAtMs: item.expiresAtMs });
    });
    return Object.freeze({ items: Object.freeze(items) });
  }

  const mailbox = Object.freeze({
    // Both operations use the existing credential's pinned, serial HTTPS
    // socket. The caller must hold a current protected authorization fence.
    async recordSharedCommunityConsent(action, guard) {
      if (!(selected.scopes & directScopes.receive) || !validSharedCommunityConsentAction(action) ||
          action.ownerFriendsProfileId !== selected.profileId ||
          action.friendsDeviceId !== selected.deviceId ||
          action.friendsRosterHead !== selected.rosterHead ||
          action.relayId !== selected.relayId || action.generationId !== selected.generationId) {
        throw mailboxError('INVALID');
      }
      const [beforeSend, operationSignal, withSend] = sendGuard(guard);
      if (!withSend) throw mailboxError('INVALID');
      return serial(() => ({ op: 'recordSharedCommunityConsent', sharedCommunityConsent: action }), reply => {
        if (!isShape(reply, ['revision']) || reply.revision !== action.revision) throw mailboxError('PROTOCOL');
        return Object.freeze({ revision: reply.revision });
      }, maxControlBytes, beforeSend, operationSignal, withSend);
    },
    async readSharedCommunityConsent(query, guard) {
      if (!(selected.scopes & directScopes.receive) || !sharedCommunityReadQueryDigest(query) ||
          query.ownerFriendsProfileId !== selected.profileId ||
          query.friendsDeviceId !== selected.deviceId ||
          query.friendsRosterHead !== selected.rosterHead ||
          query.relayId !== selected.relayId || query.generationId !== selected.generationId ||
          query.expiresAtMs <= Date.now() || query.expiresAtMs > Date.now() + 5000) {
        throw mailboxError('INVALID');
      }
      const [beforeSend, operationSignal, withSend] = sendGuard(guard);
      if (!withSend) throw mailboxError('INVALID');
      return serial(() => ({ op: 'readSharedCommunityConsent', sharedCommunityConsent: query }), reply => {
        if (!isShape(reply, reply?.found ?
          ['found', 'revision', 'state', 'actionDigest', 'authorityHead', 'hostAttestation'] :
          ['found', 'authorityHead', 'hostAttestation'])) throw mailboxError('PROTOCOL');
        return Object.freeze(reply);
      }, maxControlBytes, beforeSend, operationSignal, withSend);
    },
    async proveCommonCommunityV3(storedRequest, guard) {
      const request = storedRequest?.request;
      const local = [request?.first, request?.second].find(party => party?.friendsProfileId === selected.profileId);
      if (!(selected.scopes & directScopes.receive) || !storedRequestDigest(storedRequest) ||
          !local || local.friendsDeviceId !== selected.deviceId ||
          local.friendsRosterHead !== selected.rosterHead ||
          request.relayId !== selected.relayId || request.generationId !== selected.generationId) {
        throw mailboxError('INVALID');
      }
      const [beforeSend, operationSignal, withSend] = sendGuard(guard);
      if (!withSend) throw mailboxError('INVALID');
      return serial(() => ({ op: 'proveCommonCommunityV3', commonCommunity: storedRequest }), reply => {
        if (!isShape(reply, ['proof', 'hostAttestation'])) throw mailboxError('PROTOCOL');
        // Full signature, exact authority and protected friendship/consent
        // verification belongs to the current-card reader before display.
        return Object.freeze(reply);
      }, maxControlBytes, beforeSend, operationSignal, withSend);
    },
    get supportsFriendRosterChain() { return supportsFriendRosterChain; },
    get supportsFriendTarget() { return supportsFriendTarget; },
    get supportsFriendResolution() { return supportsFriendResolution; },
    get supportsPreacceptEvents() { return !lifetime.signal.aborted && supportsPreacceptEvents; },
    get supportsPreacceptControl() { return !lifetime.signal.aborted && supportsPreacceptControl; },
    get supportsDecisionHead() { return !lifetime.signal.aborted && supportsDecisionHead; },
    get supportsDecisionHost() { return !lifetime.signal.aborted && supportsDecisionHost; },
    get supportsDecisionV7Transfer() { return !lifetime.signal.aborted && supportsDecisionV7Transfer; },
    get supportsDecisionV7HolderLease() { return !lifetime.signal.aborted && supportsDecisionV7HolderLease; },
    get supportsDecisionV8SubmitObservation() { return !lifetime.signal.aborted && supportsDecisionV8SubmitObservation; },
    get supportsDirectConsent() { return supportsDirectConsent; },
    get supportsDirectConsentTTL() { return supportsDirectConsentTTL; },
    get supportsClosureControl() { return supportsClosureControl; },
    get supportsTemporaryOwnDeviceConsent() { return !lifetime.signal.aborted && supportsTemporaryOwnDeviceConsent; },
    get supportsDirectConsentIssue() { return supportsDirectConsentIssue; },
    get supportsRouteCandidateConsent() { return supportsRouteCandidateConsent; },
    get supportsDirectConsentRefresh() { return supportsDirectConsentRefresh; },
    get supportsDirectConsentRefreshRoster() { return supportsDirectConsentRefreshRoster; },
    get supportsDirectConsentRefreshCompletion() { return supportsDirectConsentRefreshCompletion; },
    get supportsSiblingConsent() { return supportsSiblingConsent; },
    get supportsTemporarySiblingRoster() { return supportsTemporarySiblingRoster; },
    get supportsTemporarySiblingReactivation() { return !lifetime.signal.aborted && supportsTemporarySiblingReactivation; },
    get supportsAlternateConsent() { return supportsAlternateConsent; },
    get supportsAlternateConsentLookup() { return supportsAlternateConsentLookup; },
    get supportsAlternateConsentRoster() { return supportsAlternateConsentRoster; },
    get supportsConsentSignalIdentity() { return supportsConsentSignalIdentity; },
    get supportsReadReceiptCapability() { return supportsReadReceiptCapability; },
    get supportsFileGalleryCapability() { return supportsFileGalleryCapability; },
    get supportsFilePreviewCapability() { return supportsFilePreviewCapability; },
    get supportsStandbyCapability() { return supportsStandbyCapability; },
    get supportsConsentPreKey() { return supportsConsentPreKey; },
    get supportsConsentReceiptRecovery() { return supportsConsentReceiptRecovery; },
    get supportsRefreshedConsentReceipt() { return supportsRefreshedConsentReceipt; },
    get supportsTemporarySiblingReceipt() { return supportsTemporarySiblingReceipt; },
    get supportsAttachments() { return supportsAttachments; },
    get supportsAttachmentResume() { return supportsAttachmentResume; },
    get supportsAttachmentReferences() { return supportsAttachmentReferences; },
    async submit(input, guard) {
      if (input != null && Object.hasOwn(input, 'attachmentIds')) throw mailboxError('INVALID');
      const envelope = outgoingEnvelope(input);
      if (Object.hasOwn(input, 'routeRevision')) {
        const { routeRevision } = input;
        if (!timestamp(routeRevision)) throw mailboxError('INVALID');
        envelope.routeRevision = routeRevision;
      }
      return serial(() => ({ op: 'submit', ...envelope }), sequenceFrom, undefined, ...sendGuard(guard));
    },
    async submitClosureControl(input, guard) {
      if (!supportsClosureControl || !(selected.scopes & directScopes.send)) throw mailboxError('DENIED');
      if (!isShape(input, ['recipientId', 'recipientDeviceId', 'consentDigest', 'ticket', 'expiresAtMs', 'ciphertext']) ||
          ![input.recipientId, input.recipientDeviceId, input.consentDigest, input.ticket].every(value => hex(value)) ||
          !timestamp(input.expiresAtMs) || !Buffer.isBuffer(input.ciphertext) ||
          input.ciphertext.length < 2 || input.ciphertext.length > 4096) throw mailboxError('INVALID');
      const [beforeSend, operationSignal, withSend] = sendGuard(guard);
      if (!withSend) throw mailboxError('INVALID');
      return serial(() => ({ op: 'submitClosureControl', recipientId: input.recipientId,
        recipientDeviceId: input.recipientDeviceId, consentDigest: input.consentDigest, ticket: input.ticket,
        expiresAtMs: input.expiresAtMs, ciphertext: input.ciphertext.toString('base64') }), reply => {
        if (!isShape(reply, ['senderId', 'senderDeviceId', 'ticket', 'consentDigest', 'expiresAtMs']) ||
            reply.senderId !== selected.profileId || reply.senderDeviceId !== selected.deviceId ||
            reply.ticket !== input.ticket || reply.consentDigest !== input.consentDigest ||
            reply.expiresAtMs !== input.expiresAtMs) throw mailboxError('PROTOCOL');
        return Object.freeze({ ticket: reply.ticket, expiresAtMs: reply.expiresAtMs });
      }, maxControlBytes, beforeSend, operationSignal, withSend);
    },
    async pendingClosureControl(guard) {
      if (!supportsClosureControl || !(selected.scopes & directScopes.receive)) throw mailboxError('DENIED');
      return serial(() => ({ op: 'pendingClosureControl' }), reply => {
        if (!isShape(reply, ['items']) || !Array.isArray(reply.items) || reply.items.length > 32) throw mailboxError('PROTOCOL');
        const seen = new Set();
        return Object.freeze(reply.items.map(item => {
          if (!isShape(item, ['senderId', 'senderDeviceId', 'ticket', 'consentDigest', 'expiresAtMs']) ||
              ![item.senderId, item.senderDeviceId, item.ticket, item.consentDigest].every(value => hex(value)) ||
              !timestamp(item.expiresAtMs) || seen.has(item.ticket)) throw mailboxError('PROTOCOL');
          seen.add(item.ticket);
          return Object.freeze({ ...item });
        }));
      }, maxClosurePendingBytes, ...sendGuard(guard));
    },
    async fetchClosureControl(input, guard) {
      if (!supportsClosureControl || !(selected.scopes & directScopes.receive)) throw mailboxError('DENIED');
      if (!isShape(input, ['senderId', 'senderDeviceId', 'consentDigest', 'ticket']) ||
          !Object.values(input).every(value => hex(value))) throw mailboxError('INVALID');
      const [beforeSend, operationSignal, withSend] = sendGuard(guard);
      if (!withSend) throw mailboxError('INVALID');
      return serial(() => ({ op: 'fetchClosureControl', ...input }), reply => {
        const packet = envelopeFrom(reply);
        if (packet.ciphertext.length > 4096) throw mailboxError('PROTOCOL');
        return packet;
      }, maxClosureControlBytes, beforeSend, operationSignal, withSend);
    },
    async ackClosureControl(input, digest, guard) {
      if (!supportsClosureControl || !(selected.scopes & directScopes.receive)) throw mailboxError('DENIED');
      if (!isShape(input, ['senderId', 'senderDeviceId', 'consentDigest', 'ticket']) ||
          !Object.values(input).every(value => hex(value)) || !hex(digest)) throw mailboxError('INVALID');
      const [beforeSend, operationSignal, withSend] = sendGuard(guard);
      if (!withSend) throw mailboxError('INVALID');
      // Relay settlement does not attest E2EE decryption or application.
      await serial(() => ({ op: 'ackClosureControl', ...input, digest }), acknowledgementFrom,
        maxControlBytes, beforeSend, operationSignal, withSend);
    },
    async reserveAttachment(input, guard) {
      return reserveAttachment('reserveAttachment', input, guard, attachmentReservationFrom);
    },
    async reserveAttachmentV2(input, guard) {
      if (!supportsAttachmentReferences) throw mailboxError('DENIED');
      return reserveAttachment('reserveAttachmentV2', input, guard, attachmentReservationV2From);
    },
    async fetchAttachmentReference(input, guard) {
      if (!supportsAttachmentReferences || !(selected.scopes & directScopes.receive)) throw mailboxError('DENIED');
      if (!isShape(input, ['senderId', 'senderDeviceId', 'envelopeId', 'objectId']) || !attachmentId(input.objectId)) {
        throw mailboxError('INVALID');
      }
      const address = senderAddress(input);
      const { objectId } = input;
      return serial(() => ({ op: 'fetchAttachmentReference', ...address, objectId }), reply => {
        if (!isShape(reply, ['objectId', 'routeRevision', 'expiresAtMs']) || reply.objectId !== objectId ||
            !timestamp(reply.routeRevision) || !timestamp(reply.expiresAtMs)) throw mailboxError('PROTOCOL');
        return Object.freeze({ relayId: selected.relayId, generationId: selected.generationId,
          objectId, routeRevision: reply.routeRevision, expiresAtMs: reply.expiresAtMs });
      }, maxControlBytes, ...sendGuard(guard));
    },
    async submitWithAttachments(input, guard) {
      if (!supportsAttachments || !(selected.scopes & directScopes.send)) throw mailboxError('DENIED');
      if (!isShape(input, ['recipientId', 'recipientDeviceId', 'envelopeId', 'expiresAtMs', 'ciphertext', 'attachmentIds'])
          || !Array.isArray(input.attachmentIds) || !input.attachmentIds.length || input.attachmentIds.length > maxAttachmentsPerMessage) {
        throw mailboxError('INVALID');
      }
      const attachmentIds = [...input.attachmentIds];
      if (!attachmentIds.every(attachmentId) || new Set(attachmentIds).size !== attachmentIds.length) throw mailboxError('INVALID');
      return serial(() => ({ op: 'submitWithAttachments', ...outgoingEnvelope(input), attachmentIds }),
        sequenceFrom, maxControlBytes, ...sendGuard(guard));
    },
    async uploadAttachment(input, guard) {
      if (!supportsAttachments || !(selected.scopes & directScopes.send)) throw mailboxError('DENIED');
      const { objectId, ciphertextBytes, source } = input ?? {};
      if (!isShape(input, ['objectId', 'ciphertextBytes', 'source']) || !attachmentId(objectId)
          || !timestamp(ciphertextBytes) || !(source instanceof Readable) || source.destroyed || Readable.isDisturbed(source)) {
        throw mailboxError('INVALID');
      }
      return queueAttachmentUpload({ objectId, ciphertextBytes, source }, guard);
    },
    async attachmentUploadOffset(input, guard) {
      return attachmentUploadControl('attachmentUploadOffset', input, guard);
    },
    async uploadAttachmentChunk(input, guard) {
      requireAttachmentResume();
      const { objectId, offset, length, ciphertextBytes, source } = input ?? {};
      if (!isShape(input, ['objectId', 'offset', 'length', 'ciphertextBytes', 'source']) || !attachmentId(objectId)
          || !timestamp(ciphertextBytes) || !Number.isSafeInteger(offset) || offset < 0 || offset >= ciphertextBytes
          || !timestamp(length) || length > maxAttachmentUploadChunkBytes || length > ciphertextBytes - offset
          || !(source instanceof Readable) || source.destroyed || Readable.isDisturbed(source)) {
        throw mailboxError('INVALID');
      }
      const upload = { objectId, offset, ciphertextBytes: length, totalBytes: ciphertextBytes, source };
      return queueAttachmentUpload(upload, guard);
    },
    async finishAttachmentUpload(input, guard) {
      return attachmentUploadControl('finishAttachmentUpload', input, guard);
    },
    async downloadAttachment(input, guard) {
      if (!supportsAttachments || !(selected.scopes & directScopes.receive)) throw mailboxError('DENIED');
      const { objectId, offset, ciphertextBytes, consume } = input ?? {};
      if (!isShape(input, ['senderId', 'senderDeviceId', 'envelopeId', 'objectId', 'offset', 'ciphertextBytes', 'consume'])
          || !attachmentId(objectId) || !timestamp(ciphertextBytes) || !Number.isSafeInteger(offset)
          || offset < 0 || offset >= ciphertextBytes || typeof consume !== 'function') throw mailboxError('INVALID');
      const download = { ...senderAddress(input), objectId, offset, ciphertextBytes, consume };
      return queueOperation(() => signal => exchangeAttachment(null, download, signal), ...sendGuard(guard));
    },
    async fetch(input, guard) {
      return serial(() => ({ op: 'fetch', ...senderAddress(input) }), envelopeFrom, maxWireBytes, ...sendGuard(guard));
    },
    async lookupFriendTarget(input, guard) {
      if (!supportsFriendTarget || !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (!isShape(input, ['recipientId', 'friendCode', 'requestId', 'knownRevision', 'knownHead', 'recipientDeviceId'])) {
        throw mailboxError('INVALID');
      }
      const { recipientId, friendCode, requestId, knownRevision, knownHead, recipientDeviceId } = input;
      if (!hex(recipientId) || recipientId === selected.profileId || !hex(requestId) || !base64url(friendCode, 32) ||
          !Number.isSafeInteger(knownRevision) || knownRevision < 0 || !(knownRevision === 0 ? knownHead === '' : hex(knownHead)) ||
          !(recipientDeviceId === '' || hex(recipientDeviceId))) throw mailboxError('INVALID');
      const [beforeSend, operationSignal, withSend] = sendGuard(guard);
      if (!withSend) throw mailboxError('INVALID');
      const payload = { op: 'getFriendTarget', recipientId, friendCode, requestId, knownRevision, knownHead, recipientDeviceId };
      return serial(() => payload, reply => friendTargetFrom(reply, payload), maxFriendTargetBytes, beforeSend, operationSignal, withSend);
    },
    async issueFriendCode(codeId, guard) {
      if (!(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (!hex(codeId)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'issueFriendCode', codeId }), friendCodeIssueFrom, maxControlBytes, ...sendGuard(guard));
    },
    async revokeFriendCode(codeId, guard) {
      if (!(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (!hex(codeId)) throw mailboxError('INVALID');
      await serial(() => ({ op: 'revokeFriendCode', codeId }), acknowledgementFrom, maxControlBytes, ...sendGuard(guard));
    },
    async issueOpaqueFriendCapability(input, guard) {
      if (!supportsPreacceptEvents || !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (!isShape(input, ['recipientId', 'recipientDeviceId', 'requestId', 'opaqueBearer', 'expiresAtMs']) ||
          ![input.recipientId, input.recipientDeviceId, input.requestId].every(value => hex(value)) ||
          input.recipientId === selected.profileId || !base64url(input.opaqueBearer, 32) ||
          !timestamp(input.expiresAtMs)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'issueOpaqueFriendCapability', ...input }), reply => {
        if (!isShape(reply, ['expiresAtMs']) || !timestamp(reply.expiresAtMs) ||
            reply.expiresAtMs !== input.expiresAtMs) throw mailboxError('PROTOCOL');
        return reply;
      }, maxControlBytes, ...sendGuard(guard));
    },
    async issueOpaqueFriendControlCapability(input, guard) {
      if (!supportsPreacceptControl || !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (!isShape(input, ['recipientId', 'recipientDeviceId', 'requestId', 'opaqueBearer', 'expiresAtMs']) ||
          ![input.recipientId, input.recipientDeviceId, input.requestId].every(value => hex(value)) ||
          input.recipientId === selected.profileId || !base64url(input.opaqueBearer, 32) ||
          !timestamp(input.expiresAtMs)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'issueOpaqueFriendControlCapability', ...input }), reply => {
        if (!isShape(reply, ['expiresAtMs']) || !timestamp(reply.expiresAtMs) ||
            reply.expiresAtMs !== input.expiresAtMs) throw mailboxError('PROTOCOL');
        return reply;
      }, maxControlBytes, ...sendGuard(guard));
    },
    async submitOpaqueFriendEvent(input, guard) {
      if (!supportsPreacceptEvents || !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (!isShape(input, ['recipientId', 'recipientDeviceId', 'requestId', 'envelopeId',
        'opaqueBearer', 'expiresAtMs', 'ciphertext']) ||
          ![input.recipientId, input.recipientDeviceId, input.requestId, input.envelopeId].every(value => hex(value)) ||
          input.recipientId === selected.profileId || !base64url(input.opaqueBearer, 32) ||
          !timestamp(input.expiresAtMs) || !Buffer.isBuffer(input.ciphertext) ||
          input.ciphertext.length < 2 || input.ciphertext.length > 3072) throw mailboxError('INVALID');
      const { ciphertext, ...fields } = input;
      return serial(() => ({ op: 'submitOpaqueFriendEvent', ...fields,
        ciphertext: ciphertext.toString('base64') }), sequenceFrom, undefined, ...sendGuard(guard));
    },
    async pendingOpaqueFriendEvents(cursor = null, guard) {
      if (!supportsPreacceptEvents || !(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (cursor !== null && !hex(cursor)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'pendingOpaqueFriendEvent', cursor }),
        reply => pendingOpaqueFriendEventsFrom(reply, cursor), maxPendingPageBytes, ...sendGuard(guard));
    },
    async fetchOpaqueFriendEvent(input, guard) {
      if (!supportsPreacceptEvents || !(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (!isShape(input, ['senderId', 'envelopeId']) || !hex(input.senderId) ||
          input.senderId === selected.profileId || !hex(input.envelopeId)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'fetchOpaqueFriendEvent', ...input }), envelopeFrom, maxWireBytes, ...sendGuard(guard));
    },
    async ackOpaqueFriendEvent(input, guard) {
      if (!supportsPreacceptEvents || !(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (!isShape(input, ['senderId', 'envelopeId', 'digest']) || !hex(input.senderId) ||
          input.senderId === selected.profileId || !hex(input.envelopeId) || !hex(input.digest)) throw mailboxError('INVALID');
      await serial(() => ({ op: 'ackOpaqueFriendEvent', ...input }), acknowledgementFrom,
        maxControlBytes, ...sendGuard(guard));
    },
    async submitOpaqueFriendReceipt(input, guard) {
      if (!supportsPreacceptEvents || !(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (!isShape(input, ['recipientId', 'recipientDeviceId', 'requestId', 'envelopeId',
        'expiresAtMs', 'ciphertext']) ||
          ![input.recipientId, input.recipientDeviceId, input.requestId, input.envelopeId].every(value => hex(value)) ||
          input.recipientId === selected.profileId || !timestamp(input.expiresAtMs) ||
          !Buffer.isBuffer(input.ciphertext) || input.ciphertext.length < 2 ||
          input.ciphertext.length > 3072) throw mailboxError('INVALID');
      const { ciphertext, ...fields } = input;
      return serial(() => ({ op: 'submitOpaqueFriendReceipt', ...fields,
        ciphertext: ciphertext.toString('base64') }), sequenceFrom, undefined, ...sendGuard(guard));
    },
    async pendingOpaqueFriendReceipts(cursor = null, guard) {
      if (!supportsPreacceptEvents || !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (cursor !== null && !hex(cursor)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'pendingOpaqueFriendReceipt', cursor }),
        reply => pendingOpaqueFriendReceiptsFrom(reply, cursor), maxPendingPageBytes, ...sendGuard(guard));
    },
    async fetchOpaqueFriendReceipt(input, guard) {
      if (!supportsPreacceptEvents || !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (!isShape(input, ['senderId', 'requestId', 'envelopeId']) || !hex(input.senderId) ||
          input.senderId === selected.profileId || !hex(input.requestId) || !hex(input.envelopeId)) {
        throw mailboxError('INVALID');
      }
      return serial(() => ({ op: 'fetchOpaqueFriendReceipt', ...input }), envelopeFrom,
        maxWireBytes, ...sendGuard(guard));
    },
    async ackOpaqueFriendReceipt(input, guard) {
      if (!supportsPreacceptEvents || !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (!isShape(input, ['senderId', 'requestId', 'envelopeId', 'digest']) || !hex(input.senderId) ||
          input.senderId === selected.profileId || !hex(input.requestId) || !hex(input.envelopeId) ||
          !hex(input.digest)) throw mailboxError('INVALID');
      await serial(() => ({ op: 'ackOpaqueFriendReceipt', ...input }), acknowledgementFrom,
        maxControlBytes, ...sendGuard(guard));
    },
    async submitFriendRequest(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      const body = friendRequestBody(input, selected.profileId, beforeSend, withSend);
      return serial(() => ({ op: 'submitFriend', ...body }), reply => friendRequestAcceptanceFrom(reply, body.expiresAtMs),
        undefined, beforeSend, operationSignal, withSend);
    },
    async submitDeviceFriendRequest(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      const { recipientDeviceId, senderProof, requestCommitment } = input ?? {};
      const proof = signalIdentityProof(senderProof);
      if (!hex(recipientDeviceId) || !proof || proof.profileId !== selected.profileId
        || proof.deviceId !== selected.deviceId || proof.rosterHead !== selected.rosterHead) {
        throw mailboxError('INVALID');
      }
      if (supportsDecisionHead !== (requestCommitment !== undefined) ||
          (supportsDecisionHead && (requestCommitment === null || typeof requestCommitment !== 'object' ||
            Array.isArray(requestCommitment)))) throw mailboxError('INVALID');
      const { recipientId, requestId, friendCode, expiresAtMs, ciphertext } =
        friendRequestBody(input, selected.profileId, beforeSend, withSend);
      const { rosterHead, signalPublicKey, signature } = proof;
      return serial(() => ({ op: 'submitDeviceFriend', recipientId, recipientDeviceId, requestId,
        friendCode, expiresAtMs, ciphertext, rosterHead, signalPublicKey, signature,
        ...(supportsDecisionHead && { requestCommitment }) }),
      reply => friendRequestAcceptanceFrom(reply, expiresAtMs), undefined, beforeSend, operationSignal, withSend);
    },
    async fetchFriendRequestSender(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      const { senderId, requestId } = input ?? {};
      if (!hex(senderId) || senderId === selected.profileId || !hex(requestId) || !validSendGuards(beforeSend, withSend)) {
        throw mailboxError('INVALID');
      }
      return serial(() => ({ op: 'getFriendIdentity', senderId, requestId }), reply => friendRequestSenderFrom(reply, senderId),
        maxFriendSenderBytes, beforeSend, operationSignal, withSend);
    },
    async confirmFriendDecisionGenesis(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!supportsDecisionHead || !(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (!isShape(input, ['requesterId', 'requestId', 'decisionGenesis']) ||
          !hex(input.requesterId) || input.requesterId === selected.profileId || !hex(input.requestId) ||
          !isShape(input.decisionGenesis, ['version', 'scope', 'holderDeviceId', 'holderDeviceKey',
            'rosterHead', 'issuedAtMs', 'expiresAtMs', 'signature']) ||
          !isShape(input.decisionGenesis.scope, ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest']) ||
          input.decisionGenesis.scope.localProfileId !== selected.profileId ||
          input.decisionGenesis.scope.peerProfileId !== input.requesterId ||
          input.decisionGenesis.scope.requestId !== input.requestId ||
          input.decisionGenesis.holderDeviceId !== selected.deviceId ||
          !validSendGuards(beforeSend, withSend)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'confirmFriendDecisionGenesis', ...input }), reply => {
        if (!isShape(reply, ['ok']) || reply.ok !== true) throw mailboxError('PROTOCOL');
        return true;
      }, 128, beforeSend, operationSignal, withSend);
    },
    async observeFriendDecisionHost(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!supportsDecisionHost || !(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (!isShape(input, ['requesterId', 'requestId', 'digest', 'clientNonce']) ||
          !hex(input.requesterId) || input.requesterId === selected.profileId ||
          !hex(input.requestId) || !hex(input.digest) || !hex(input.clientNonce) ||
          !validSendGuards(beforeSend, withSend)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'observeFriendDecisionHost', ...input }), reply => {
        const artifact = reply?.hostAttestation;
        const fields = artifact?.schema === 3 ? ['schema', 'scope', 'head', 'decision',
          'clientNonce', 'expiresAtMs', 'issuerKeyId', 'signature', 'lineage'] :
          ['schema', 'scope', 'head', 'decision', 'clientNonce', 'expiresAtMs', 'issuerKeyId', 'signature'];
        if (!isShape(reply, ['hostAttestation']) ||
            ![1, 2, 3].includes(artifact?.schema) || !isShape(artifact, fields) ||
            (artifact.schema === 3 && (!isShape(artifact.lineage,
              ['predecessorHead', 'transitionHead', 'approvalDigest']) ||
              !isShape(artifact.lineage.predecessorHead, ['revision', 'operation', 'digest']) ||
              !isShape(artifact.lineage.transitionHead, ['revision', 'operation', 'digest']))) ||
            artifact.clientNonce !== input.clientNonce) throw mailboxError('PROTOCOL');
        // The caller must verify the Host signature against an independently
        // installed key, the signed holder chain and the protected checkpoint.
        return reply.hostAttestation;
      }, 4096, beforeSend, operationSignal, withSend);
    },
    // F8 observation is scoped to the requester submit session. The receive
    // operation above and every recipient mutation keep their existing gate.
    async observeFriendDecisionHostSubmitV8(input, guard) {
      if (!supportsDecisionV8SubmitObservation ||
          !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (!isShape(input, ['requesterId', 'requestId', 'digest', 'clientNonce']) ||
          input.requesterId !== selected.profileId || !hex(input.requestId) ||
          !hex(input.digest) || !hex(input.clientNonce)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'observeFriendDecisionHost', ...input }), reply => {
        const artifact = reply?.hostAttestation;
        if (!isShape(reply, ['hostAttestation']) || !isShape(artifact,
          ['schema', 'scope', 'head', 'decision', 'clientNonce', 'expiresAtMs',
            'issuerKeyId', 'signature', 'lineage']) || artifact.schema !== 4 ||
            !isShape(artifact.lineage, ['predecessorHead', 'transitionHead', 'approvalDigest']) ||
            !isShape(artifact.lineage.predecessorHead, ['revision', 'operation', 'digest']) ||
            !isShape(artifact.lineage.transitionHead, ['revision', 'operation', 'digest']) ||
            artifact.clientNonce !== input.clientNonce ||
            artifact.decision?.requesterId !== input.requesterId ||
            artifact.decision?.requestId !== input.requestId ||
            artifact.decision?.friendRequestDigest !== input.digest) throw mailboxError('PROTOCOL');
        return artifact;
      }, 4096, ...sendGuard(guard));
    },
    async observeFriendDecisionHostReceiveV8(input, guard) {
      if (!supportsDecisionV8SubmitObservation ||
          !(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (!isShape(input, ['requesterId', 'requestId', 'digest', 'clientNonce']) ||
          !hex(input.requesterId) || input.requesterId === selected.profileId ||
          !hex(input.requestId) || !hex(input.digest) || !hex(input.clientNonce))
        throw mailboxError('INVALID');
      return serial(() => ({ op: 'observeFriendDecisionHost', ...input }), reply => {
        const artifact = reply?.hostAttestation;
        if (!isShape(reply, ['hostAttestation']) || !isShape(artifact,
          ['schema', 'scope', 'head', 'decision', 'clientNonce', 'expiresAtMs',
            'issuerKeyId', 'signature', 'lineage']) || artifact.schema !== 4 ||
            !isShape(artifact.lineage, ['predecessorHead', 'transitionHead', 'approvalDigest']) ||
            !isShape(artifact.lineage.predecessorHead, ['revision', 'operation', 'digest']) ||
            !isShape(artifact.lineage.transitionHead, ['revision', 'operation', 'digest']) ||
            artifact.clientNonce !== input.clientNonce ||
            artifact.decision?.requesterId !== input.requesterId ||
            artifact.decision?.requestId !== input.requestId ||
            artifact.decision?.friendRequestDigest !== input.digest ||
            artifact.decision?.recipientId !== selected.profileId) throw mailboxError('PROTOCOL');
        return artifact;
      }, 4096, ...sendGuard(guard));
    },
    async beginFriendDecisionTransfer(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!supportsDecisionHead || !(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (!isShape(input, ['requesterId', 'requestId', 'decisionTransfer']) ||
          !hex(input.requesterId) || input.requesterId === selected.profileId || !hex(input.requestId) ||
          !isShape(input.decisionTransfer, ['version', 'scope', 'fromEpoch', 'toEpoch',
            'fromDeviceId', 'toDeviceId', 'toDeviceKey', 'rosterHead', 'predecessor',
            'issuedAtMs', 'expiresAtMs', 'signature']) ||
          !isShape(input.decisionTransfer.scope, ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest']) ||
          input.decisionTransfer.scope.localProfileId !== selected.profileId ||
          input.decisionTransfer.scope.peerProfileId !== input.requesterId ||
          input.decisionTransfer.scope.requestId !== input.requestId ||
          input.decisionTransfer.fromDeviceId !== selected.deviceId ||
          !validSendGuards(beforeSend, withSend)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'beginFriendDecisionTransfer', ...input }), reply => {
        if (!isShape(reply, ['ok']) || reply.ok !== true) throw mailboxError('PROTOCOL');
        return true;
      }, 128, beforeSend, operationSignal, withSend);
    },
    // Transport surface only. No production caller is wired until v7 ACK,
    // confirmation, complete-audience routing and Host/checkpoint gates exist.
    async beginFriendDecisionTransferV7(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!supportsDecisionV7Transfer || !(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (!isShape(input, ['requesterId', 'requestId', 'decisionGenesis', 'decisionTransfer']) ||
          !hex(input.requesterId) || input.requesterId === selected.profileId || !hex(input.requestId) ||
          !prepareF7DecisionFrame('genesis', input.decisionGenesis) ||
          !prepareF7DecisionFrame('transfer', input.decisionTransfer) ||
          Buffer.byteLength(JSON.stringify(input.decisionGenesis)) > 2048 ||
          Buffer.byteLength(JSON.stringify(input.decisionTransfer)) > 2048 ||
          input.decisionGenesis.scope.localProfileId !== selected.profileId ||
          input.decisionGenesis.scope.peerProfileId !== input.requesterId ||
          input.decisionGenesis.scope.requestId !== input.requestId ||
          input.decisionTransfer.scope.localProfileId !== selected.profileId ||
          input.decisionTransfer.scope.peerProfileId !== input.requesterId ||
          input.decisionTransfer.scope.requestId !== input.requestId ||
          input.decisionTransfer.scope.requestDigest !== input.decisionGenesis.scope.requestDigest ||
          input.decisionTransfer.predecessorProtocol !== 7 ||
          input.decisionTransfer.fromDeviceId !== selected.deviceId ||
          input.decisionTransfer.rosterHead !== selected.rosterHead ||
          !validSendGuards(beforeSend, withSend)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'beginFriendDecisionTransferV7', ...input }), reply => {
        if (!isShape(reply, ['ok']) || reply.ok !== true) throw mailboxError('PROTOCOL');
        return true;
      }, 128, beforeSend, operationSignal, withSend);
    },
    async ackFriendDecisionTransfer(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!supportsDecisionHead || !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (!isShape(input, ['requesterId', 'requestId', 'decisionTransfer', 'decisionAck']) ||
          input.requesterId !== selected.profileId || !hex(input.requestId) ||
          !isShape(input.decisionTransfer?.scope, ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest']) ||
          input.decisionTransfer.scope.peerProfileId !== selected.profileId ||
          input.decisionTransfer.scope.requestId !== input.requestId ||
          !isShape(input.decisionAck, ['version', 'kind', 'requestId', 'requestDigest', 'intentDigest',
            'fromEpoch', 'toEpoch', 'fromDeviceId', 'toDeviceId', 'predecessor', 'issuedAtMs', 'signature']) ||
          input.decisionAck.requestId !== input.requestId ||
          !validSendGuards(beforeSend, withSend)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'ackFriendDecisionTransfer', ...input }), reply => {
        if (!isShape(reply, ['ok']) || reply.ok !== true) throw mailboxError('PROTOCOL');
        return true;
      }, 128, beforeSend, operationSignal, withSend);
    },
    // Transport surface only. The protected caller and complete recipient
    // fanout are not enabled by this negotiated mailbox capability.
    async ackFriendDecisionTransferV7(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!supportsDecisionV7Transfer || !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (!isShape(input, ['requesterId', 'requestId', 'decisionGenesis', 'decisionTransfer', 'decisionAck']) ||
          input.requesterId !== selected.profileId || !hex(input.requestId) || !f7Handoff(input) ||
          input.decisionGenesis.scope.peerProfileId !== selected.profileId ||
          !validSendGuards(beforeSend, withSend)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'ackFriendDecisionTransferV7', ...input }), reply => {
        if (!isShape(reply, ['ok']) || reply.ok !== true) throw mailboxError('PROTOCOL');
        return true;
      }, 128, beforeSend, operationSignal, withSend);
    },
    async claimFriendDecisionSuccessorPreKey(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!supportsDecisionHead || !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (!isShape(input, ['requesterId', 'requestId', 'decisionTransfer', 'decisionAck']) ||
          input.requesterId !== selected.profileId || !hex(input.requestId) ||
          !isShape(input.decisionTransfer?.scope, ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest']) ||
          input.decisionTransfer.scope.peerProfileId !== selected.profileId ||
          input.decisionTransfer.scope.requestId !== input.requestId ||
          !hex(input.decisionTransfer?.toDeviceId) ||
          !isShape(input.decisionAck, ['version', 'kind', 'requestId', 'requestDigest', 'intentDigest',
            'fromEpoch', 'toEpoch', 'fromDeviceId', 'toDeviceId', 'predecessor', 'issuedAtMs', 'signature']) ||
          input.decisionAck.requestId !== input.requestId ||
          input.decisionAck.toDeviceId !== input.decisionTransfer.toDeviceId ||
          !validSendGuards(beforeSend, withSend)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'claimFriendDecisionSuccessorPreKey', ...input }), reply => {
        if (!isShape(reply, ['proof'])) throw mailboxError('PROTOCOL');
        const proof = parseFriendsSignalPreKeyProof(reply.proof);
        if (!proof || proof.relayId !== selected.relayId || proof.generationId !== selected.generationId ||
            proof.profileId !== input.decisionTransfer.scope.localProfileId ||
            proof.deviceId !== input.decisionTransfer.toDeviceId) throw mailboxError('PROTOCOL');
        // The sender must still verify the signed publication against the
        // current recipient roster before protected Signal initialization.
        return proof;
      }, maxControlBytes, beforeSend, operationSignal, withSend);
    },
    // The F7 continuation uses a distinct Server operation and the full signed
    // genesis/transfer/ACK tuple. No caller is enabled until Host and audience
    // gates can authorize a current successor route.
    async claimFriendDecisionSuccessorPreKeyV7(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!supportsDecisionV7Transfer || !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (!isShape(input, ['requesterId', 'requestId', 'decisionGenesis', 'decisionTransfer', 'decisionAck']) ||
          input.requesterId !== selected.profileId || !hex(input.requestId) || !f7Handoff(input) ||
          input.decisionGenesis.scope.peerProfileId !== selected.profileId ||
          !validSendGuards(beforeSend, withSend)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'claimFriendDecisionSuccessorPreKeyV7', ...input }), reply => {
        if (!isShape(reply, ['proof'])) throw mailboxError('PROTOCOL');
        const proof = parseFriendsSignalPreKeyProof(reply.proof);
        if (!proof || proof.relayId !== selected.relayId || proof.generationId !== selected.generationId ||
            proof.profileId !== input.decisionTransfer.scope.localProfileId ||
            proof.deviceId !== input.decisionTransfer.toDeviceId) throw mailboxError('PROTOCOL');
        // The protected caller must verify the signed publication against the
        // current exact roster before initializing any Signal session.
        return proof;
      }, maxControlBytes, beforeSend, operationSignal, withSend);
    },
    async issueFriendDecisionSuccessorControl(input, guard) {
      if (!supportsDecisionHead || !supportsPreacceptControl ||
          !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (!isShape(input, ['requesterId', 'requestId', 'decisionTransfer', 'decisionAck',
        'opaqueBearer', 'expiresAtMs']) || input.requesterId !== selected.profileId ||
          !hex(input.requestId) || !base64url(input.opaqueBearer, 32) || !timestamp(input.expiresAtMs) ||
          input.decisionTransfer?.scope?.peerProfileId !== selected.profileId ||
          input.decisionTransfer?.scope?.requestId !== input.requestId ||
          input.decisionAck?.requestId !== input.requestId ||
          input.decisionAck?.toDeviceId !== input.decisionTransfer?.toDeviceId) throw mailboxError('INVALID');
      return serial(() => ({ op: 'issueFriendDecisionSuccessorControl', ...input }), reply => {
        if (!isShape(reply, ['expiresAtMs']) || reply.expiresAtMs !== input.expiresAtMs) {
          throw mailboxError('PROTOCOL');
        }
        return reply;
      }, maxControlBytes, ...sendGuard(guard));
    },
    async issueFriendDecisionSuccessorControlV7(input, guard) {
      if (!supportsDecisionV7Transfer || !supportsPreacceptControl ||
          !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (!isShape(input, ['requesterId', 'requestId', 'decisionGenesis', 'decisionTransfer',
            'decisionAck', 'opaqueBearer', 'expiresAtMs']) ||
          input.requesterId !== selected.profileId || !hex(input.requestId) || !f7Handoff(input) ||
          input.decisionGenesis.scope.peerProfileId !== selected.profileId ||
          !base64url(input.opaqueBearer, 32) || !timestamp(input.expiresAtMs) ||
          input.expiresAtMs > input.decisionTransfer.expiresAtMs) throw mailboxError('INVALID');
      return serial(() => ({ op: 'issueFriendDecisionSuccessorControlV7', ...input }), reply => {
        if (!isShape(reply, ['expiresAtMs']) || reply.expiresAtMs !== input.expiresAtMs) {
          throw mailboxError('PROTOCOL');
        }
        return reply;
      }, maxControlBytes, ...sendGuard(guard));
    },
    // Transport only. The returned Host lease is untrusted until a separate
    // verifier checks its signature, current head, exact holder and roster.
    // Neither this method nor the negotiated header enables remote withdraw.
    async issueFriendDecisionV7HolderCapabilities(input, guard) {
      if (!supportsDecisionV7HolderLease || !(selected.scopes & friendRequestScopes.submit)) {
        throw mailboxError('DENIED');
      }
      if (!isShape(input, ['requesterId', 'requestId', 'digest', 'decisionGenesis',
            'holderCapabilities', 'expiresAtMs']) ||
          input.requesterId !== selected.profileId || !hex(input.requestId) || !hex(input.digest) ||
          !Array.isArray(input.holderCapabilities) || input.holderCapabilities.length < 1 ||
          input.holderCapabilities.length > 17 || !timestamp(input.expiresAtMs) ||
          !f7Proof(input.decisionGenesis, 'genesis') ||
          input.decisionGenesis.originProtocol !== 7 ||
          input.decisionGenesis.scope.peerProfileId !== selected.profileId ||
          input.decisionGenesis.scope.requestId !== input.requestId ||
          input.decisionGenesis.scope.requestDigest !== input.digest ||
          input.expiresAtMs > input.decisionGenesis.expiresAtMs) throw mailboxError('INVALID');
      let previous = '';
      const bearers = new Set(), nonces = new Set();
      for (const holder of input.holderCapabilities) {
        if (!isShape(holder, ['recipientDeviceId', 'opaqueBearer', 'clientNonce']) ||
            !hex(holder.recipientDeviceId) || holder.recipientDeviceId <= previous ||
            !hex(holder.clientNonce) || !base64url(holder.opaqueBearer, 32) ||
            bearers.has(holder.opaqueBearer) || nonces.has(holder.clientNonce)) throw mailboxError('INVALID');
        previous = holder.recipientDeviceId;
        bearers.add(holder.opaqueBearer);
        nonces.add(holder.clientNonce);
      }
      return serial(() => ({ op: 'issueFriendDecisionV7HolderCapabilities', ...input }), reply => {
        const leases = reply?.leases;
        const committedHead = reply?.committedHead;
        if (!isShape(reply, ['leases', 'committedHead']) || !Array.isArray(leases) ||
            !isShape(committedHead, ['revision', 'operation', 'digest']) ||
            !Number.isSafeInteger(committedHead.revision) || committedHead.revision < 1 ||
            !hex(committedHead.operation) || !hex(committedHead.digest) ||
            leases.length !== input.holderCapabilities.length) throw mailboxError('PROTOCOL');
        let first;
        for (let index = 0; index < leases.length; index++) {
          const lease = leases[index], holder = input.holderCapabilities[index];
          if (!isShape(lease, ['schema', 'scope', 'head', 'lineage',
              'decision', 'holder', 'budget', 'capabilityDigest', 'clientNonce', 'issuedAtMs',
              'expiresAtMs', 'issuerKeyId', 'signature']) || lease.schema !== 1 ||
            lease.scope?.relayId !== selected.relayId ||
            lease.scope?.generationId !== selected.generationId ||
            lease.decision?.requesterId !== selected.profileId ||
            lease.decision?.requestId !== input.requestId ||
            lease.decision?.friendRequestDigest !== input.digest ||
            lease.decision?.recipientId !== input.decisionGenesis.scope.localProfileId ||
            lease.holder?.deviceId !== holder.recipientDeviceId ||
            lease.clientNonce !== holder.clientNonce ||
            lease.capabilityDigest !== createHash('sha256')
              .update(Buffer.from(holder.opaqueBearer, 'base64url')).digest('hex') ||
            lease.budget?.audienceCount !== leases.length ||
            !hex(lease.issuerKeyId) || !base64url(lease.signature, 64) ||
            !timestamp(lease.issuedAtMs) || !timestamp(lease.expiresAtMs) ||
            lease.expiresAtMs <= lease.issuedAtMs ||
            lease.expiresAtMs - lease.issuedAtMs > 30_000 ||
            first && (JSON.stringify(lease.scope) !== JSON.stringify(first.scope) ||
              JSON.stringify(lease.head) !== JSON.stringify(first.head) ||
              JSON.stringify(lease.lineage) !== JSON.stringify(first.lineage) ||
              JSON.stringify(lease.decision) !== JSON.stringify(first.decision) ||
              JSON.stringify(lease.budget) !== JSON.stringify(first.budget) ||
              lease.issuerKeyId !== first.issuerKeyId)) throw mailboxError('PROTOCOL');
          first ??= lease;
        }
        if (!Number.isSafeInteger(first?.head?.revision) ||
            committedHead.revision !== first.head.revision + 1 ||
            committedHead.operation === first.head.operation ||
            committedHead.digest === first.head.digest) throw mailboxError('PROTOCOL');
        return Object.freeze({ status: 'unverified', leases: Object.freeze(leases),
          committedHead: Object.freeze(committedHead) });
      }, maxWireBytes, ...sendGuard(guard));
    },
    async confirmFriendDecisionTransfer(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!supportsDecisionHead || !(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (!isShape(input, ['requesterId', 'requestId', 'decisionTransfer', 'decisionAck', 'decisionConfirmation']) ||
          !hex(input.requesterId) || input.requesterId === selected.profileId || !hex(input.requestId) ||
          !isShape(input.decisionTransfer?.scope, ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest']) ||
          input.decisionTransfer.scope.localProfileId !== selected.profileId ||
          input.decisionTransfer.scope.peerProfileId !== input.requesterId ||
          input.decisionTransfer.scope.requestId !== input.requestId ||
          !isShape(input.decisionConfirmation, ['version', 'scope', 'transferDigest',
            'requesterAckDigest', 'deviceId', 'issuedAtMs', 'signature']) ||
          input.decisionConfirmation.deviceId !== selected.deviceId ||
          !validSendGuards(beforeSend, withSend)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'confirmFriendDecisionTransfer', ...input }), reply => {
        if (!isShape(reply, ['ok']) || reply.ok !== true) throw mailboxError('PROTOCOL');
        return true;
      }, 128, beforeSend, operationSignal, withSend);
    },
    async confirmFriendDecisionTransferV7(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!supportsDecisionV7Transfer || !(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (!isShape(input, ['requesterId', 'requestId', 'decisionGenesis', 'decisionTransfer',
            'decisionAck', 'decisionConfirmation']) ||
          !hex(input.requesterId) || input.requesterId === selected.profileId ||
          !hex(input.requestId) || !f7Handoff(input) ||
          input.decisionGenesis.scope.localProfileId !== selected.profileId ||
          input.decisionGenesis.scope.peerProfileId !== input.requesterId ||
          input.decisionTransfer.toDeviceId !== selected.deviceId ||
          !f7Proof(input.decisionConfirmation, 'confirm') ||
          input.decisionConfirmation.predecessorProtocol !== 7 ||
          input.decisionConfirmation.scope.localProfileId !== selected.profileId ||
          input.decisionConfirmation.scope.peerProfileId !== input.requesterId ||
          input.decisionConfirmation.scope.requestId !== input.requestId ||
          input.decisionConfirmation.scope.requestDigest !== input.decisionGenesis.scope.requestDigest ||
          input.decisionConfirmation.deviceId !== selected.deviceId ||
          input.decisionConfirmation.transferDigest !== createHash('sha256')
            .update(JSON.stringify(input.decisionTransfer)).digest('hex') ||
          input.decisionConfirmation.requesterAckDigest !== createHash('sha256')
            .update(JSON.stringify(input.decisionAck)).digest('hex') ||
          !validSendGuards(beforeSend, withSend)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'confirmFriendDecisionTransferV7', ...input }), reply => {
        if (!isShape(reply, ['ok']) || reply.ok !== true) throw mailboxError('PROTOCOL');
        return true;
      }, 128, beforeSend, operationSignal, withSend);
    },
    async fetchFriendRequestRosterChain(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!supportsFriendRosterChain || !(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (!isShape(input, ['senderId', 'requestId', 'knownRevision', 'knownHead', 'rosterHead'])) throw mailboxError('INVALID');
      const { senderId, requestId, knownRevision, knownHead, rosterHead } = input;
      if (!hex(senderId) || senderId === selected.profileId || !hex(requestId) || !hex(knownHead) || !hex(rosterHead)
        || knownHead === rosterHead || !timestamp(knownRevision) || knownRevision === Number.MAX_SAFE_INTEGER
        || !validSendGuards(beforeSend, withSend)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'getFriendRosterChain', senderId, requestId, knownRevision, knownHead, rosterHead }),
        reply => friendRosterChainFrom(reply, knownRevision), maxFriendRosterChainBytes, beforeSend, operationSignal, withSend);
    },
    async fetchFriendRequest(input, { signal: operationSignal, withSend } = {}) {
      if (!(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      const { senderId, requestId } = input ?? {};
      if (!hex(senderId) || senderId === selected.profileId || !hex(requestId)
          || (withSend !== undefined && typeof withSend !== 'function')) throw mailboxError('INVALID');
      return serial(() => ({ op: 'fetchFriend', senderId, requestId }), envelopeFrom, maxWireBytes, undefined, operationSignal, withSend);
    },
    async acknowledgeFriendRequest(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      const { senderId, requestId, digest } = input ?? {};
      if (!hex(senderId) || senderId === selected.profileId || !hex(requestId) || !hex(digest)
          || !validSendGuards(beforeSend, withSend)) throw mailboxError('INVALID');
      await serial(() => ({ op: 'acknowledgeFriend', senderId, requestId, digest }),
        acknowledgementFrom, maxControlBytes, beforeSend, operationSignal, withSend);
    },
    async submitFriendResolution(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!supportsFriendResolution || !(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (!isShape(input, ['requesterId', 'requestId', 'expiresAtMs', 'ciphertext'])) throw mailboxError('INVALID');
      const { requesterId, requestId, expiresAtMs, ciphertext } = input;
      if (!hex(requesterId) || requesterId === selected.profileId || !hex(requestId) || !timestamp(expiresAtMs)
          || !Buffer.isBuffer(ciphertext) || !ciphertext.length || ciphertext.length > maxCiphertextBytes
          || !validSendGuards(beforeSend, withSend)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'submitFriendResolution', requesterId, requestId, expiresAtMs, ciphertext: ciphertext.toString('base64') }),
        reply => friendRequestAcceptanceFrom(reply, expiresAtMs), maxControlBytes, beforeSend, operationSignal, withSend);
    },
    async fetchFriendResolution(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!supportsFriendResolution || !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (!isShape(input, ['requestId']) || !hex(input.requestId) || !validSendGuards(beforeSend, withSend)) {
        throw mailboxError('INVALID');
      }
      const { requestId } = input;
      return serial(() => ({ op: 'fetchFriendResolution', requestId }), envelopeFrom,
        maxWireBytes, beforeSend, operationSignal, withSend);
    },
    async acknowledgeFriendResolution(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!supportsFriendResolution || !(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      if (!isShape(input, ['requestId', 'digest']) || !hex(input.requestId) || !hex(input.digest)
        || !validSendGuards(beforeSend, withSend)) throw mailboxError('INVALID');
      const { requestId, digest } = input;
      await serial(() => ({ op: 'acknowledgeFriendResolution', requestId, digest }),
        acknowledgementFrom, maxControlBytes, beforeSend, operationSignal, withSend);
    },
    async prepareTemporaryOwnDeviceConsent(input, guard) {
      return temporaryOwnDeviceConsentControl('prepareTemporaryOwnDeviceConsent', input, guard, readTemporaryOwnDeviceConsentPrepare,
        (reply, { peerDeviceId }) => readTemporaryOwnDeviceConsentOffer(reply,
          { expected: { ...selected, peerDeviceId }, nowMs: Date.now() }));
    },
    async confirmTemporaryOwnDeviceConsent(input, guard) {
      return temporaryOwnDeviceConsentControl('confirmTemporaryOwnDeviceConsent', input, guard,
        readTemporaryOwnDeviceConsentConfirm, readTemporaryOwnDeviceConsentConfirmation);
    },
    async revokeTemporaryOwnDeviceConsent(input, guard) {
      return temporaryOwnDeviceConsentControl('revokeTemporaryOwnDeviceConsent', input, guard,
        readTemporaryOwnDeviceConsentRevoke, readTemporaryOwnDeviceConsentRevocation);
    },
    async issueDirectConsent(input, guard) {
      if (!supportsDirectConsentIssue) throw mailboxError('DENIED');
      const includeRouteExpiry = input?.includeRouteExpiry === true;
      return directConsentControl('issueDirectConsent', input, ['requesterId', 'requestId'], guard,
        reply => directConsentOfferFrom(reply, includeRouteExpiry), includeRouteExpiry);
    },
    async joinRouteCandidateConsent(input, guard) {
      if (!supportsRouteCandidateConsent || (selected.scopes & directConsentScopes) !== directConsentScopes) throw mailboxError('DENIED');
      if (!isShape(input, ['rendezvousId', 'peerProfileId', 'peerDeviceId', 'expiresAtMs'])) throw mailboxError('INVALID');
      const { rendezvousId, peerProfileId, peerDeviceId, expiresAtMs } = input;
      if (![rendezvousId, peerProfileId, peerDeviceId].every(value => hex(value)) || peerProfileId === selected.profileId ||
          !timestamp(expiresAtMs) || expiresAtMs <= Date.now()) throw mailboxError('INVALID');
      const [beforeSend, operationSignal, withSend] = sendGuard(guard);
      if (!withSend) throw mailboxError('INVALID');
      return serial(() => ({ op: 'joinRouteCandidateConsent', rendezvousId, peerProfileId, peerDeviceId, expiresAtMs }), reply => {
        if (isShape(reply, ['status']) && reply.status === 'waiting') return { status: 'waiting' };
        if (!isShape(reply, ['status', 'digest', 'challengeExpiresAtMs', 'routeExpiresAtMs']) || reply.status !== 'ready' ||
            !hex(reply.digest) || !timestamp(reply.challengeExpiresAtMs) || reply.challengeExpiresAtMs > expiresAtMs ||
            !timestamp(reply.routeExpiresAtMs) || reply.routeExpiresAtMs <= reply.challengeExpiresAtMs) throw mailboxError('PROTOCOL');
        return { status: 'ready', digest: reply.digest, challengeExpiresAtMs: reply.challengeExpiresAtMs,
          routeExpiresAtMs: reply.routeExpiresAtMs };
      }, maxControlBytes, beforeSend, operationSignal, start => withSend(() => {
        if (expiresAtMs > Date.now()) start();
      }));
    },
    async issueDirectConsentRefresh(input, guard) {
      if (!supportsDirectConsentRefresh) throw mailboxError('DENIED');
      const anchorDigest = input?.digest;
      return directConsentControl('issueDirectConsentRefresh', input, ['digest'], guard, reply => {
        const offer = directConsentOfferFrom(reply, true, true);
        if (offer.digest === anchorDigest) throw mailboxError('PROTOCOL');
        return offer;
      });
    },
    async getDirectConsentRefreshRoster(input, guard) {
      if (!supportsDirectConsentRefreshRoster) throw mailboxError('DENIED');
      return consentRosterControl('getDirectConsentRefreshRoster', input, guard);
    },
    async getDirectConsentRefreshCompletion(input, guard) {
      if (!supportsDirectConsentRefreshCompletion) throw mailboxError('DENIED');
      if (input?.digest === input?.anchorDigest) throw mailboxError('INVALID');
      return directConsentControl('getDirectConsentRefreshCompletion', input, ['digest', 'anchorDigest'], guard, reply => {
        if (!isShape(reply, ['sendRevision', 'receiveRevision', 'routeExpiresAtMs', 'localRosterHead', 'peerRosterHead']) ||
            !timestamp(reply.sendRevision) || !timestamp(reply.receiveRevision) || !timestamp(reply.routeExpiresAtMs) ||
            !hex(reply.localRosterHead) || !hex(reply.peerRosterHead)) throw mailboxError('PROTOCOL');
        return Object.freeze({ ...reply });
      });
    },
    async confirmDirectConsentRefresh(input, guard) {
      if (!supportsDirectConsentRefresh) throw mailboxError('DENIED');
      if (input?.digest === input?.anchorDigest) throw mailboxError('INVALID');
      return directConsentControl('confirmDirectConsentRefresh', input, ['digest', 'anchorDigest'], guard, directConsentResultFrom);
    },
    async requestSiblingConsent(input, guard) {
      if (!isShape(input, ['anchorDigest', 'attemptId', 'siblingDeviceId', 'replaceDigest']) ||
          ![input.anchorDigest, input.attemptId, input.siblingDeviceId].every(value => hex(value)) ||
          (input.replaceDigest !== '' && !hex(input.replaceDigest))) throw mailboxError('INVALID');
      const { anchorDigest, attemptId, siblingDeviceId, replaceDigest } = input;
      return siblingConsentControl('requestSiblingConsent', { anchorDigest, attemptId, siblingDeviceId, replaceDigest },
        guard, reply => siblingOfferFrom(reply, siblingDeviceId));
    },
    async listSiblingConsentRequests(guard) {
      return siblingConsentControl('listSiblingConsentRequests', {}, guard, siblingInboxFrom);
    },
    async acceptSiblingConsent(input, guard) {
      if (!isShape(input, ['attemptId', 'ticket']) || !hex(input.attemptId) || !hex(input.ticket)) throw mailboxError('INVALID');
      const { attemptId, ticket } = input;
      return siblingConsentControl('acceptSiblingConsent', { attemptId, ticket }, guard, siblingOfferFrom);
    },
    async getTemporarySiblingConsentRoster(input, guard) {
      if (!supportsTemporarySiblingRoster || (selected.scopes & directConsentScopes) !== directConsentScopes) throw mailboxError('DENIED');
      if (!isShape(input, ['digest', 'knownRevision', 'knownHead']) || !hex(input.digest)) throw mailboxError('INVALID');
      if (input.knownRevision !== 0 || input.knownHead !== '') return consentRosterControl('getTemporarySiblingConsentRoster', input, guard);
      const { digest } = input;
      const [beforeSend, operationSignal, withSend] = sendGuard(guard);
      if (!withSend) throw mailboxError('INVALID');
      return serial(() => ({ op: 'getTemporarySiblingConsentRoster', digest, knownRevision: 0, knownHead: '' }), reply => {
        if (!isShape(reply, ['roster', 'chain']) || !Array.isArray(reply.chain) || reply.chain.length !== 0) throw mailboxError('PROTOCOL');
        return Object.freeze({ roster: friendRoster(reply.roster), chain: Object.freeze([]) });
      }, maxFriendTargetBytes, beforeSend, operationSignal, withSend);
    },
    async getTemporarySiblingReactivationEligibility(input, guard) {
      if (!supportsTemporarySiblingReactivation) throw mailboxError('DENIED');
      return directConsentControl('getTemporarySiblingReactivationEligibility', input, ['digest'], guard, reply => {
        if (!isShape(reply, ['eligible']) || reply.eligible !== true) throw mailboxError('PROTOCOL');
        return Object.freeze({ eligible: true });
      });
    },
    async issueTemporarySiblingReactivation(input, guard) {
      if (!supportsTemporarySiblingReactivation) throw mailboxError('DENIED');
      const predecessor = input?.digest;
      return directConsentControl('issueTemporarySiblingReactivation', input, ['digest'], guard, reply => {
        const offer = directConsentOfferFrom(reply, true, true);
        if (offer.digest === predecessor) throw mailboxError('PROTOCOL');
        return Object.freeze(offer);
      });
    },
    async confirmTemporarySiblingReactivation(input, guard) {
      if (!supportsTemporarySiblingReactivation || (selected.scopes & directConsentScopes) !== directConsentScopes) throw mailboxError('DENIED');
      const vote = readTemporarySiblingReactivationVote(input);
      const [beforeSend, operationSignal, withSend] = sendGuard(guard);
      if (!vote || !withSend) throw mailboxError('INVALID');
      return serial(() => ({ op: 'confirmTemporarySiblingReactivation', ...vote }), directConsentResultFrom,
        maxControlBytes, beforeSend, operationSignal, withSend);
    },
    async getAlternateConsentRoster(input, guard) {
      if (!supportsAlternateConsentRoster) throw mailboxError('DENIED');
      return consentRosterControl('getAlternateConsentRoster', input, guard);
    },
    async requestAlternateConsent(input, guard) {
      if (!supportsAlternateConsent) throw mailboxError('DENIED');
      return alternateRequestControl('requestAlternateConsent', input, guard);
    },
    async lookupAlternateConsentRequest(input, guard) {
      if (!supportsAlternateConsentLookup) throw mailboxError('DENIED');
      return alternateRequestControl('lookupAlternateConsentRequest', input, guard);
    },
    async listAlternateConsentRequests(guard) {
      if (!supportsAlternateConsent) throw mailboxError('DENIED');
      return siblingConsentControl('listAlternateConsentRequests', {}, guard, siblingInboxFrom);
    },
    async acceptAlternateConsent(input, guard) {
      if (!supportsAlternateConsent) throw mailboxError('DENIED');
      if (!isShape(input, ['attemptId', 'ticket']) || !hex(input.attemptId) || !hex(input.ticket)) throw mailboxError('INVALID');
      const { attemptId, ticket } = input;
      return siblingConsentControl('acceptAlternateConsent', { attemptId, ticket }, guard, alternateOfferFrom);
    },
    async confirmAlternateConsent(input, guard) {
      if (!supportsAlternateConsent) throw mailboxError('DENIED');
      return directConsentControl('confirmAlternateConsent', input, ['digest'], guard, directConsentResultFrom);
    },
    async confirmDirectConsent(input, guard) {
      return directConsentControl('confirmDirectConsent', input, ['digest'], guard, directConsentResultFrom);
    },
    async lookupDirectConsent(input, guard) {
      return directConsentControl('lookupDirectConsent', input, ['digest'], guard, reply => {
        if (isShape(reply, ['active']) && reply.active === false) return { active: false };
        if (!isShape(reply, ['active', 'sendRevision', 'receiveRevision', 'expiresAtMs']) || reply.active !== true ||
            ![reply.sendRevision, reply.receiveRevision, reply.expiresAtMs].every(timestamp)) throw mailboxError('PROTOCOL');
        return { active: true, sendRevision: reply.sendRevision, receiveRevision: reply.receiveRevision, expiresAtMs: reply.expiresAtMs };
      });
    },
    async lookupDirectConsentV2(input, guard) {
      if (!supportsDirectConsentTTL) throw mailboxError('DENIED');
      return directConsentControl('lookupDirectConsentV2', input, ['digest'], guard, reply => {
        if (isShape(reply, ['version', 'active']) && reply.version === 2 && reply.active === false) return { active: false };
        if (!isShape(reply, ['version', 'active', 'sendRevision', 'receiveRevision', 'expiresAtMs',
          'observedAtMs', 'maxMessageTTLms', 'maxAttachmentTTLms']) || reply.version !== 2 || reply.active !== true ||
          ![reply.sendRevision, reply.receiveRevision, reply.expiresAtMs, reply.observedAtMs,
            reply.maxMessageTTLms].every(timestamp) ||
          !Number.isSafeInteger(reply.maxAttachmentTTLms) || reply.maxAttachmentTTLms < 0 ||
          reply.maxMessageTTLms < 2000 ||
          !Number.isSafeInteger(reply.observedAtMs + reply.maxMessageTTLms) ||
          reply.maxAttachmentTTLms > reply.maxMessageTTLms || reply.expiresAtMs <= reply.observedAtMs) {
          throw mailboxError('PROTOCOL');
        }
        return Object.freeze({ ...reply });
      });
    },
    async fetchConsentSignalIdentity(input, guard) {
      if (!supportsConsentSignalIdentity) throw mailboxError('DENIED');
      if (!isShape(input, ['digest', 'peerProfileId', 'peerDeviceId', 'peerRosterHead']) ||
          ![input.peerProfileId, input.peerDeviceId, input.peerRosterHead].every(value => hex(value)) ||
          input.peerProfileId === selected.profileId) throw mailboxError('INVALID');
      return directConsentControl('getConsentSignalIdentity', { digest: input.digest }, ['digest'], guard, reply => {
        const proof = isShape(reply, ['proof']) ? signalIdentityProof(reply.proof) : null;
        if (!proof || proof.profileId !== input.peerProfileId || proof.deviceId !== input.peerDeviceId ||
            proof.rosterHead !== input.peerRosterHead) throw mailboxError('PROTOCOL');
        // The caller verifies this device signature against its trusted roster.
        return Object.freeze(proof);
      });
    },
    async publishReadReceiptCapability(input, guard) {
      requireReadReceiptCapability();
      const proof = isShape(input, ['proof']) ? readReceiptCapabilityProof(input.proof, selected) : null;
      if (!proof || proof.profileId !== selected.profileId || proof.deviceId !== selected.deviceId ||
          proof.rosterHead !== selected.rosterHead) throw mailboxError('INVALID');
      await readReceiptCapabilityControl({ op: 'publishReadReceiptCapability', proof }, guard, acknowledgementFrom);
    },
    async getReadReceiptCapability(input, guard) {
      requireReadReceiptCapability();
      if (!isShape(input, ['digest']) || !hex(input.digest)) throw mailboxError('INVALID');
      return readReceiptCapabilityControl({ op: 'getReadReceiptCapability', digest: input.digest }, guard, reply => {
        if (!isShape(reply, ['proof'])) throw mailboxError('PROTOCOL');
        if (reply.proof === null) return null;
        const proof = readReceiptCapabilityProof(reply.proof, selected);
        if (!proof || proof.profileId === selected.profileId) throw mailboxError('PROTOCOL');
        // The caller must verify the signature against its current exact peer and Signal pin.
        return proof;
      });
    },
    async publishFileGalleryCapability(input, guard) {
      requireFileGalleryCapability();
      const proof = isShape(input, ['proof']) ? readReceiptCapabilityProof(input.proof, selected, friendsFileGalleryCapability) : null;
      if (!proof || proof.profileId !== selected.profileId || proof.deviceId !== selected.deviceId ||
          proof.rosterHead !== selected.rosterHead) throw mailboxError('INVALID');
      await readReceiptCapabilityControl({ op: 'publishFileGalleryCapability', proof }, guard, acknowledgementFrom);
    },
    async getFileGalleryCapability(input, guard) {
      requireFileGalleryCapability();
      if (!isShape(input, ['digest', 'peerProfileId', 'peerDeviceId', 'peerRosterHead']) ||
          ![input.digest, input.peerProfileId, input.peerDeviceId, input.peerRosterHead].every(value => hex(value)) ||
          input.peerProfileId === selected.profileId) throw mailboxError('INVALID');
      return readReceiptCapabilityControl({ op: 'getFileGalleryCapability', digest: input.digest }, guard, reply => {
        if (!isShape(reply, ['proof'])) throw mailboxError('PROTOCOL');
        if (reply.proof === null) return null;
        const proof = readReceiptCapabilityProof(reply.proof, selected, friendsFileGalleryCapability);
        if (!proof || proof.profileId !== input.peerProfileId || proof.deviceId !== input.peerDeviceId ||
            proof.rosterHead !== input.peerRosterHead) throw mailboxError('PROTOCOL');
        return proof;
      });
    },
    async publishFilePreviewCapability(input, guard) {
      if (!supportsFilePreviewCapability) throw mailboxError('DENIED');
      requireFileGalleryCapability();
      const proof = isShape(input, ['proof']) ? readReceiptCapabilityProof(input.proof, selected, friendsFilePreviewCapability) : null;
      if (!proof || proof.profileId !== selected.profileId || proof.deviceId !== selected.deviceId ||
          proof.rosterHead !== selected.rosterHead) throw mailboxError('INVALID');
      await readReceiptCapabilityControl({ op: 'publishFilePreviewCapability', proof }, guard, acknowledgementFrom);
    },
    async getFilePreviewCapability(input, guard) {
      if (!supportsFilePreviewCapability) throw mailboxError('DENIED');
      requireFileGalleryCapability();
      if (!isShape(input, ['digest', 'routeRevision', 'peerProfileId', 'peerDeviceId', 'peerRosterHead']) ||
          ![input.digest, input.peerProfileId, input.peerDeviceId, input.peerRosterHead].every(value => hex(value)) ||
          !timestamp(input.routeRevision) || input.peerProfileId === selected.profileId) throw mailboxError('INVALID');
      return readReceiptCapabilityControl({ op: 'getFilePreviewCapability', digest: input.digest }, guard, reply => {
        if (!isShape(reply, ['proof'])) throw mailboxError('PROTOCOL');
        if (reply.proof === null) return null;
        const proof = readReceiptCapabilityProof(reply.proof, selected, friendsFilePreviewCapability);
        if (!proof || proof.profileId !== input.peerProfileId || proof.deviceId !== input.peerDeviceId || proof.supported !== true ||
            proof.rosterHead !== input.peerRosterHead || proof.consentDigest !== input.digest || proof.routeRevision !== input.routeRevision) {
          throw mailboxError('PROTOCOL');
        }
        return proof;
      });
    },
    async publishStandbyCapability(input, guard) {
      if (!isShape(input, ['proof'])) throw mailboxError('INVALID');
      const feature = input.proof?.feature;
      requireStandbyCapability(feature);
      const proof = readReceiptCapabilityProof(input.proof, selected, feature);
      if (!proof || proof.profileId !== selected.profileId || proof.deviceId !== selected.deviceId ||
          proof.rosterHead !== selected.rosterHead) throw mailboxError('INVALID');
      await readReceiptCapabilityControl({ op: 'publishStandbyCapability', proof }, guard, acknowledgementFrom);
    },
    async getStandbyCapability(input, guard) {
      if (!isShape(input, ['feature', 'digest', 'peerProfileId', 'peerDeviceId', 'peerRosterHead']) ||
          ![input.digest, input.peerProfileId, input.peerDeviceId, input.peerRosterHead].every(value => hex(value)) ||
          input.peerProfileId === selected.profileId) throw mailboxError('INVALID');
      const { feature, digest } = input;
      requireStandbyCapability(feature);
      return readReceiptCapabilityControl({ op: 'getStandbyCapability', feature, digest }, guard, reply => {
        if (!isShape(reply, ['proof'])) throw mailboxError('PROTOCOL');
        if (reply.proof === null) return null;
        const proof = readReceiptCapabilityProof(reply.proof, selected, feature);
        if (!proof || proof.profileId !== input.peerProfileId || proof.deviceId !== input.peerDeviceId ||
            proof.rosterHead !== input.peerRosterHead) throw mailboxError('PROTOCOL');
        return proof;
      });
    },
    async claimConsentSignalPreKey(input, guard, reportTemporaryExpiry = false) {
      if (!supportsConsentPreKey) throw mailboxError('DENIED');
      if (reportTemporaryExpiry && !supportsTemporarySiblingRoster) throw mailboxError('DENIED');
      if (!isShape(input, ['digest', 'attemptId', 'peerProfileId', 'peerDeviceId', 'peerRosterHead']) ||
          ![input.peerProfileId, input.peerDeviceId, input.peerRosterHead].every(value => hex(value)) ||
          input.peerProfileId === selected.profileId) throw mailboxError('INVALID');
      return directConsentControl('claimConsentPreKey', { digest: input.digest, attemptId: input.attemptId }, ['digest', 'attemptId'],
        guard, (reply, expiry) => {
          if (!isShape(reply, ['proof'])) throw mailboxError('PROTOCOL');
          if (reportTemporaryExpiry && expiry !== undefined) {
            if (expiry.length !== 1 || expiry[0] !== '1' || reply.proof !== null) throw mailboxError('PROTOCOL');
            return { status: 'claim-expired' };
          }
          if (reply.proof === null) return null;
          const proof = parseFriendsSignalPreKeyProof(reply.proof);
          if (!proof || proof.relayId !== selected.relayId || proof.generationId !== selected.generationId ||
              proof.profileId !== input.peerProfileId || proof.deviceId !== input.peerDeviceId ||
              proof.rosterHead !== input.peerRosterHead) throw mailboxError('PROTOCOL');
          return proof;
        });
    },
    async publishConsentReceipt(input, guard) {
      if (!supportsConsentReceiptRecovery) throw mailboxError('DENIED');
      if (!isShape(input, ['digest', 'ciphertext']) || !hex(input.digest) || !Buffer.isBuffer(input.ciphertext) ||
          input.ciphertext.length < 2 || input.ciphertext.length > maxConsentReceiptBytes) throw mailboxError('INVALID');
      const { digest, ciphertext } = input;
      await siblingConsentControl('publishConsentReceipt', { digest, ciphertext: ciphertext.toString('base64') }, guard, acknowledgementFrom);
    },
    async getConsentReceipt(input, guard) {
      if (!supportsConsentReceiptRecovery) throw mailboxError('DENIED');
      return directConsentControl('getConsentReceipt', input, ['digest'], guard, consentReceiptFrom);
    },
    async getRefreshedConsentReceipt(input, guard) {
      if (!supportsRefreshedConsentReceipt) throw mailboxError('DENIED');
      if (input?.digest === input?.anchorDigest) throw mailboxError('INVALID');
      return directConsentControl('getRefreshedConsentReceipt', input, ['digest', 'anchorDigest'], guard, consentReceiptFrom);
    },
    async invalidateDirectConsent(input, guard) {
      await directConsentControl('invalidateDirectConsent', input, ['digest', 'requestId'], guard, acknowledgementFrom);
    },
    async pendingFriendRequests(cursor = null, guard) {
      if (!(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      if (cursor !== null && !hex(cursor)) throw mailboxError('INVALID');
      return serial(() => ({ op: 'pendingFriend', cursor }), reply => pendingFriendRequestsFrom(reply, cursor),
        maxPendingPageBytes, ...sendGuard(guard));
    },
    async pending(cursor = null, guard) {
      if (cursor !== null && !hex(cursor)) throw mailboxError('INVALID');
      if (!(selected.scopes & directScopes.receive)) throw mailboxError('DENIED');
      return serial(() => ({ op: 'pending', cursor }), reply => pendingFrom(reply, cursor), maxPendingPageBytes, ...sendGuard(guard));
    },
    async publishSignalIdentity(input, guard) {
      if (!(selected.scopes & directScopes.send)) throw mailboxError('DENIED');
      const proof = signalIdentityProof(input);
      if (!proof || proof.profileId !== selected.profileId || proof.deviceId !== selected.deviceId
          || proof.rosterHead !== selected.rosterHead) throw mailboxError('INVALID');
      const { rosterHead, signalPublicKey, signature } = proof;
      await serial(() => ({ op: 'publishIdentity', rosterHead, signalPublicKey, signature }),
        acknowledgementFrom, maxSignalIdentityBytes, ...sendGuard(guard));
    },
    async claimSignalPreKey(input, { signal: operationSignal, beforeSend, withSend } = {}) {
      if (!(selected.scopes & friendRequestScopes.submit)) throw mailboxError('DENIED');
      const { recipientId, recipientDeviceId, requestId, friendCode } = input ?? {};
      if (![recipientId, recipientDeviceId, requestId].every(value => hex(value)) || recipientId === selected.profileId
        || !base64url(friendCode, 32) || (beforeSend !== undefined && typeof beforeSend !== 'function') ||
        (withSend !== undefined && (typeof withSend !== 'function' || beforeSend !== undefined))) {
        throw mailboxError('INVALID');
      }
      return serial(() => ({ op: 'claimPreKey', recipientId, recipientDeviceId, requestId, friendCode }), reply => {
        if (!isShape(reply, ['proof'])) throw mailboxError('PROTOCOL');
        if (reply.proof === null) return null;
        const proof = parseFriendsSignalPreKeyProof(reply.proof);
        if (!proof || proof.relayId !== selected.relayId || proof.generationId !== selected.generationId
          || proof.profileId !== recipientId || proof.deviceId !== recipientDeviceId) throw mailboxError('PROTOCOL');
        // The caller still verifies the signature with the current recipient roster.
        return proof;
      }, maxControlBytes, beforeSend, operationSignal, withSend);
    },
    async publishSignalPreKey(input, guard) {
      if (!(selected.scopes & friendRequestScopes.receive)) throw mailboxError('DENIED');
      const proof = parseFriendsSignalPreKeyProof(input);
      if (!proof || !claimFields.every(field => proof[field] === selected[field])) throw mailboxError('INVALID');
      await serial(() => ({ op: 'publishPreKey', proof }), acknowledgementFrom,
        maxControlBytes, ...sendGuard(guard));
    },
    async fetchSignalIdentity(input, guard) {
      if (!(selected.scopes & directScopes.receive)) throw mailboxError('DENIED');
      const reference = senderAddress(input);
      return serial(() => ({ op: 'getIdentity', ...reference }), reply => {
        const proof = isShape(reply, ['proof']) ? signalIdentityProof(reply.proof) : null;
        if (!proof || proof.profileId !== reference.senderId || proof.deviceId !== reference.senderDeviceId) {
          throw mailboxError('PROTOCOL');
        }
        // The caller still verifies the signature against the trusted current roster.
        return Object.freeze(proof);
      }, maxSignalIdentityBytes, ...sendGuard(guard));
    },
    async acknowledge(input, digestHex, guard) {
      if (!hex(digestHex)) throw mailboxError('INVALID');
      await serial(() => ({ op: 'acknowledge', ...senderAddress(input), digest: digestHex }), acknowledgementFrom, undefined, ...sendGuard(guard));
    },
    close,
    release,
  });
  const route = Object.freeze({ origin: target.origin, relayId: selected.relayId,
    generationId: selected.generationId, tlsFingerprint: selected.fingerprint });
  authenticated.set(mailbox, { profileId: selected.profileId, deviceId: selected.deviceId, route,
    scopes: selected.scopes, signal: lifetime.signal, refreshAt, supportsFriendResolution, storageClass });
  return mailbox;
}

// Shared pinned HTTP primitives for the separate own-device protocol lane.
const relayMailboxWire = Object.freeze({ MailboxAgent, mailboxTarget, openPinnedMailboxSocket, guardedSend, readMailboxResponse,
  challengeFrom, credentialFrom, sequenceFrom, pendingFrom, envelopeFrom, acknowledgementFrom, mailboxError,
  isShape, hex, timestamp, maxControlBytes, maxPendingPageBytes, requestTimeoutMs });

module.exports = { openRelayMailbox, publishRelayRoster, requireDirectMailbox, readAuthenticatedDirectMailboxRoute, readAuthenticatedFriendRequestRoute,
  readAuthenticatedFriendResolutionRoute, readAuthenticatedDirectMailboxStorage, relayMailboxWire };
