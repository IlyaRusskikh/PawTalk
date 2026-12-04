'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readFriendsRelationshipEvidenceFromTransaction } = require('./friends-relationship-proof.cjs');
const { readFriendsClosureImportGuardFromTransaction } = require('./friends-relationship-closure.cjs');
const { createSharedPinChange } = require('./dm-shared-pin.cjs');
const { applyOwnDeviceSharedPin, readSharedPinChange } = require('./dm-shared-pin-state.cjs');
const { ownSharedUnpinJobApproval, readCurrentOwnSharedUnpinGrantFromTransaction } = require('./friends-own-shared-unpin-approval.cjs');
const { listOwnSharedUnpinJobsFromTransaction, pinOwnSharedUnpinReceiptFromTransaction,
  completeOwnSharedUnpinJobFromTransaction } = require('./friends-own-shared-unpin-jobs.cjs');
const { sameOwnDeviceRelayRoute } = require('./friends-own-device-relay-choice.cjs');

const receiptNamespace = 'friends-own-unpin-receipts';
const maxReceipts = 64;
const maxReceiptBytes = 32 * 1024;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const operation = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const equals = (first, second) => JSON.stringify(first) === JSON.stringify(second);
const invalid = () => Object.assign(new Error('Invalid authenticated own-device shared-unpin transfer'), { code: 'DM_OWN_UNPIN_TRANSFER_INVALID' });
const digest = value => createHash('sha256').update(value).digest('hex');

function exact(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function matchesOwnSharedUnpinCapability(grant, context, role) {
  if (!grant || context?.temporaryRoom || !['sender', 'recipient'].includes(role)) return false;
  const outgoing = role === 'sender';
  return context.profileId === grant.profileId && context.rosterHead === grant.rosterHead &&
    context.senderDeviceId === (outgoing ? grant.deviceId : grant.peerDeviceId) &&
    context.recipientDeviceId === (outgoing ? grant.peerDeviceId : grant.deviceId) &&
    context.routeRevision === (outgoing ? grant.sendRevision : grant.receiveRevision) &&
    context.expiresAtMs === grant.expiresAtMs && sameOwnDeviceRelayRoute(context.route, grant.route);
}

function readReceipt(input) {
  if (!exact(input, ['operationId', 'envelopeId', 'ciphertextDigest', 'eventId', 'expiresAtMs']) ||
      !operation(input.operationId) || ![input.envelopeId, input.ciphertextDigest, input.eventId].every(id) || !time(input.expiresAtMs)) throw invalid();
  const { operationId, envelopeId, ciphertextDigest, eventId, expiresAtMs } = input;
  return { operationId, envelopeId, ciphertextDigest, eventId, expiresAtMs };
}

function receiptOperation(receipt) {
  return digest(signatureFrame('pawtalk-friends-own-unpin-receipt-operation-v1', receipt.operationId, receipt.envelopeId,
    receipt.ciphertextDigest, receipt.eventId)).slice(0, 32);
}

const receiptKey = grant => [grant.profileId, grant.deviceId].join('.');

function readReceiptRecord(input) {
  if (!exact(input, ['receipt', 'peerId', 'episodeId', 'friendSinceMs', 'authorProfileId', 'messageId']) ||
      ![input.peerId, input.episodeId, input.authorProfileId, input.messageId].every(id) || !time(input.friendSinceMs)) throw invalid();
  return { receipt: readReceipt(input.receipt), peerId: input.peerId, episodeId: input.episodeId,
    friendSinceMs: input.friendSinceMs, authorProfileId: input.authorProfileId, messageId: input.messageId };
}

async function loadReceipts(tx, grant) {
  const raw = await tx.getState(receiptNamespace, receiptKey(grant));
  if (raw === null) return [];
  let encoded;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > maxReceiptBytes) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    if (!exact(saved, ['approvalDigest', 'records']) || !id(saved.approvalDigest)) throw invalid();
    const { approvalDigest, records } = saved;
    if (!Array.isArray(records) || !records.length || records.length > maxReceipts) throw invalid();
    const canonical = records.map(readReceiptRecord);
    encoded = Buffer.from(JSON.stringify({ approvalDigest, records: canonical }));
    if (!raw.equals(encoded) || canonical.some(({ receipt }, index) => index > 0 &&
        canonical[index - 1].receipt.operationId >= receipt.operationId)) throw invalid();
    return approvalDigest === grant.approvalDigest ? canonical : [];
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    encoded?.fill(0);
  }
}

async function rememberReceipt(tx, grant, record, nowMs) {
  const next = readReceiptRecord(record);
  const saved = (await loadReceipts(tx, grant)).filter(({ receipt }) => receipt.expiresAtMs > nowMs);
  const previous = saved.find(({ receipt }) => receipt.operationId === next.receipt.operationId);
  if (previous) {
    if (!equals(previous, next)) throw invalid();
    return;
  }
  if (saved.length >= maxReceipts) throw invalid();
  saved.push(next);
  saved.sort((left, right) => left.receipt.operationId < right.receipt.operationId ? -1 : 1);
  const bytes = Buffer.from(JSON.stringify({ approvalDigest: grant.approvalDigest, records: saved }));
  try {
    if (bytes.length > maxReceiptBytes) throw invalid();
    await tx.putState(receiptNamespace, receiptKey(grant), bytes);
  } finally { bytes.fill(0); }
}

async function listOwnSharedUnpinReceiptsFromTransaction(tx, grant, nowMs) {
  return (await loadReceipts(tx, grant)).filter(({ receipt }) => receipt.expiresAtMs > nowMs);
}

function readChange(input, profileId, senderDeviceId) {
  if (!exact(input, ['operationId', 'peerId', 'episodeId', 'event']) || !operation(input.operationId) ||
      !id(input.peerId) || input.peerId === profileId || !id(input.episodeId)) throw invalid();
  const event = createSharedPinChange(input.event, [profileId, input.peerId]);
  if (!equals(event, input.event) || event.actorProfileId !== profileId || event.actorDeviceId !== senderDeviceId || event.pinned !== false) throw invalid();
  return { operationId: input.operationId, peerId: input.peerId, episodeId: input.episodeId, event };
}

// Dedicated application frames share the established pair Signal transport.
// The accepted episode identifier and original event stay in the ciphertext.
function createOwnSharedUnpinTransfer({ storage, context, role, deviceId, options, clock }) {
  const { grant, job, receipt, requireCurrent, authorizeEpisode } = options ?? {};
  if (!matchesOwnSharedUnpinCapability(grant, context, role) || deviceId !== grant.deviceId || typeof requireCurrent !== 'function' ||
      typeof authorizeEpisode !== 'function' ||
      (role === 'sender' ? Boolean(job) === Boolean(receipt) || (job && !operation(job.operationId))
        : job !== undefined || receipt !== undefined)) throw invalid();
  const { profileId } = grant;
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  const approval = ownSharedUnpinJobApproval(grant);
  const receiptJob = receipt && readReceiptRecord(receipt);
  const episodeGuards = new WeakMap();
  const operationId = role === 'sender' && (job?.operationId ?? receiptOperation(receiptJob.receipt));
  const key = [profileId, context.senderDeviceId, context.recipientDeviceId, grant.approvalDigest, ...(operationId ? [operationId] : [])].join('.');

  async function permits(tx, nowMs) {
    const checked = await readCurrentOwnSharedUnpinGrantFromTransaction(tx, { profileId, deviceId, rosterHead: grant.rosterHead, nowMs });
    return equals(checked, grant) && requireCurrent() === true;
  }

  function check(tx) {
    const authorize = episodeGuards.get(tx);
    return authorize === undefined || authorize() === true;
  }

  async function accepted(tx, witness, nowMs) {
    const { peerId, episodeId, friendSinceMs, pairRevision, event = witness } = witness;
    const { authorProfileId, messageId } = event;
    const snapshot = await pairs.readPairFromTransaction(tx, profileId, peerId);
    if (!snapshot?.pair || !time(snapshot.pair.friendSinceMs) || (friendSinceMs !== undefined && snapshot.pair.friendSinceMs !== friendSinceMs) ||
        (pairRevision !== undefined && snapshot.pair.revision !== pairRevision)) return null;
    const allowed = await readFriendsClosureImportGuardFromTransaction(tx, { localProfileId: profileId });
    if (!allowed({ peerProfileId: peerId, episodeId })) return null;
    const saved = await readFriendsRelationshipEvidenceFromTransaction(tx, { localProfileId: profileId,
      peerProfileId: peerId, pair: snapshot.pair, nowMs });
    // Both signatures authenticate the episode, but an offline replica may
    // have missed a later removal or block. Hold the caller's independent
    // reconciliation fence through the protected write before applying data.
    if (saved?.episodeId !== episodeId) return null;
    // The policy reads separately verified, already persisted freshness
    // through this transaction. It performs no network I/O and returns a
    // synchronous fence polled again before commit and the Relay handoff.
    const authorize = await authorizeEpisode(tx, { profileId, peerId, episodeId, context, role, nowMs });
    if (typeof authorize !== 'function' || authorize() !== true || requireCurrent() !== true) return null;
    episodeGuards.set(tx, authorize);
    const room = { profileId, deviceId, peerId, friendSinceMs: snapshot.pair.friendSinceMs };
    const reference = { authorProfileId, messageId };
    return await tx.readSharedPinTextReference?.({ ...room, ...reference }) === 'ready' ? { room, reference } : null;
  }

  function body(binding, envelopeId, expiresAtMs, payload, kind) {
    if (![binding, envelopeId].every(id) || !time(expiresAtMs) || expiresAtMs > grant.expiresAtMs) throw invalid();
    const change = kind === 'own-shared-unpin';
    if (!change && kind !== 'own-shared-unpin-applied') throw invalid();
    return { version: 1, kind, binding, envelopeId, expiresAtMs,
      payload: change ? readChange(payload, profileId, context.senderDeviceId) : readReceipt(payload) };
  }

  async function capture(tx) {
    const nowMs = clock();
    if (!await permits(tx, nowMs)) return null;
    if (job) {
      const current = (await listOwnSharedUnpinJobsFromTransaction(tx, { approval, nowMs })).find(item => item.operationId === operationId);
      if (!current || current.eventId !== job.eventId || (job.expectedReceipt && !equals(job.expectedReceipt, current.expectedReceipt))) return null;
      const scoped = await accepted(tx, current, nowMs);
      if (!scoped) return null;
      const event = await readSharedPinChange(tx, scoped.room, scoped.reference, job.eventId);
      if (!event) return null;
      return readChange({ operationId, peerId: current.peerId, episodeId: current.episodeId,
        event }, profileId, deviceId);
    }
    const available = (await listOwnSharedUnpinReceiptsFromTransaction(tx, grant, nowMs)).some(item => equals(item, receiptJob));
    return available && await accepted(tx, receiptJob, nowMs) ? receiptJob.receipt : null;
  }

  async function apply(tx, raw, binding, envelopeId, expiresAtMs, ciphertextDigest) {
    const nowMs = clock();
    if (!Buffer.isBuffer(raw) || raw.length === 0 || raw.length > 2048 || !await permits(tx, nowMs)) throw invalid();
    const parsed = JSON.parse(raw.toString('utf8'));
    const frame = body(binding, envelopeId, expiresAtMs, parsed?.payload, parsed?.kind);
    const canonical = Buffer.from(JSON.stringify(frame));
    try { if (!raw.equals(canonical)) throw invalid(); }
    finally { canonical.fill(0); }
    const payload = frame.payload;
    if (frame.kind === 'own-shared-unpin-applied') {
      if (payload.expiresAtMs !== expiresAtMs || !await completeOwnSharedUnpinJobFromTransaction(tx,
        { approval, ...payload, nowMs, verifyCurrent: pending => accepted(tx, pending, nowMs) })) throw invalid();
      return 'applied';
    }
    const scoped = await accepted(tx, payload, nowMs);
    if (!scoped) throw invalid();
    const result = await applyOwnDeviceSharedPin(tx, scoped.room, scoped.reference, payload.event, context.senderDeviceId);
    if (!['applied', 'duplicate'].includes(result)) throw invalid();
    await rememberReceipt(tx, grant, { receipt: { operationId: payload.operationId, envelopeId, ciphertextDigest,
      eventId: payload.event.eventId, expiresAtMs }, peerId: payload.peerId, episodeId: payload.episodeId, friendSinceMs: scoped.room.friendSinceMs,
      ...scoped.reference }, nowMs);
    return result;
  }

  return Object.freeze({ key, operationId, approvalDigest: grant.approvalDigest, current: requireCurrent, permits, check, capture, apply,
    encode: (binding, envelopeId, expiresAtMs, payload) => body(binding, envelopeId, expiresAtMs, payload,
      job ? 'own-shared-unpin' : 'own-shared-unpin-applied'),
    async staged(tx, { envelopeId, ciphertextDigest, expiresAtMs }) {
      if (job) await pinOwnSharedUnpinReceiptFromTransaction(tx, { job, envelopeId, ciphertextDigest, expiresAtMs });
    },
  });
}

module.exports = { matchesOwnSharedUnpinCapability, createOwnSharedUnpinTransfer, listOwnSharedUnpinReceiptsFromTransaction };
