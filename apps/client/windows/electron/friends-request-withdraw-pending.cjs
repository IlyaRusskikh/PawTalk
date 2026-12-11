'use strict';

const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { planPrivateFriendProof } = require('./friends-proof-service.cjs');
const { readFriendsRelationshipRequestFromTransaction } = require('./friends-relationship-proof.cjs');
const { verifyPrivateFriendRequest, verifyPrivateFriendResolution } = require('./friends-request-proof.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

// This protected ledger has no network sender. A pending entry means only that
// the original request must not be retried while a remote protocol is absent.
const pendingNamespace = 'friends-withdraw-pending';
const incomingNamespace = 'friends-withdraw-incoming';
const preparedNamespace = 'friends-proof-outbox';
const maximumIncoming = 32;
const maximumBytes = 32 * 2048;
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const requestFields = ['requestId', 'senderProfileId', 'senderRoot', 'recipientProfileId', 'issuedAtMs', 'expiresAtMs', 'signature'];
const withdrawalFields = ['kind', 'actorProfileId', 'actorRoot', 'requestId', 'requestDigest', 'issuedAtMs', 'signature'];
const pendingFields = ['version', 'localProfileId', 'peerProfileId', 'requestId', 'requestDigest', 'issuedAtMs', 'expiresAtMs',
  'requestProof', 'withdrawalProof'];
const incomingFields = ['requestId', 'requestDigest', 'expiresAtMs', 'requestProof', 'withdrawalProof'];

function invalid() { return new Error('Invalid protected Friends withdrawal state'); }
class StaleWithdrawal extends Error {}
function pairKey(localProfileId, peerProfileId) {
  if (!isId(localProfileId) || !isId(peerProfileId) || localProfileId === peerProfileId) throw invalid();
  return localProfileId + '.' + peerProfileId;
}
function pendingKey(localProfileId, peerProfileId, requestId) {
  if (!isId(requestId)) throw invalid();
  return pairKey(localProfileId, peerProfileId) + '.' + requestId;
}
function proofShape(requestProof, withdrawalProof) {
  return exact(requestProof, requestFields) && exact(withdrawalProof, withdrawalFields) &&
    withdrawalProof.kind === 'withdraw' && withdrawalProof.requestId === requestProof.requestId &&
    withdrawalProof.actorProfileId === requestProof.senderProfileId &&
    withdrawalProof.actorRoot === requestProof.senderRoot;
}
function readCanonical(raw, parse, limit) {
  if (raw === null) return null;
  let encoded;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > limit) throw invalid();
    const parsed = JSON.parse(raw.toString('utf8'));
    const value = parse(parsed);
    if (!value) throw invalid();
    encoded = Buffer.from(JSON.stringify(value));
    if (!raw.equals(encoded)) throw invalid();
    return value;
  } catch { throw invalid(); }
  finally { if (Buffer.isBuffer(raw)) raw.fill(0); encoded?.fill(0); }
}
function pendingShape(value) {
  if (!exact(value, pendingFields) || value.version !== 1 ||
      ![value.localProfileId, value.peerProfileId, value.requestId, value.requestDigest].every(isId) ||
      !isTime(value.issuedAtMs) || !isTime(value.expiresAtMs) || value.issuedAtMs >= value.expiresAtMs ||
      !proofShape(value.requestProof, value.withdrawalProof) || value.requestProof.requestId !== value.requestId ||
      value.requestProof.recipientProfileId !== value.peerProfileId ||
      value.requestProof.senderProfileId !== value.localProfileId ||
      value.requestProof.expiresAtMs < value.expiresAtMs ||
      value.withdrawalProof.requestDigest !== value.requestDigest) return null;
  return value;
}
async function readPendingWithdrawalFromTransaction(tx, { localProfileId, peerProfileId, requestId }) {
  const raw = await tx.getState(pendingNamespace, pendingKey(localProfileId, peerProfileId, requestId));
  const value = readCanonical(raw, pendingShape, 2048);
  if (!value) return null;
  if (value.localProfileId !== localProfileId || value.peerProfileId !== peerProfileId ||
      value.requestId !== requestId || friendsProfileIdForRoot(value.requestProof.senderRoot) !== localProfileId ||
      !await verifyExact(value.requestProof, value.withdrawalProof, localProfileId, peerProfileId,
        value.requestProof.senderRoot, value.issuedAtMs) ||
      value.requestDigest !== value.withdrawalProof.requestDigest) throw invalid();
  return value;
}

async function verifyExact(requestProof, withdrawalProof, senderProfileId, recipientProfileId, senderRoot, nowMs) {
  if (!proofShape(requestProof, withdrawalProof) || !isTime(nowMs) ||
      requestProof.senderProfileId !== senderProfileId || requestProof.recipientProfileId !== recipientProfileId ||
      requestProof.senderRoot !== senderRoot || nowMs >= requestProof.expiresAtMs) return null;
  const request = await verifyPrivateFriendRequest({ proof: requestProof, expectedSenderProfileId: senderProfileId,
    expectedRecipientProfileId: recipientProfileId, pinnedSenderRoot: senderRoot, nowMs });
  if (request.status !== 'verified' || withdrawalProof.requestDigest !== request.request.requestDigest) return null;
  const withdrawal = await verifyPrivateFriendResolution({ request: request.request, proof: withdrawalProof,
    pinnedActorRoot: senderRoot, nowMs });
  return withdrawal.status === 'verified' && withdrawal.event.kind === 'withdraw' ? request.request : null;
}

// Not exposed through IPC. A trusted signer is called only after a protected
// preflight, then the same exact request is rechecked in the writer. This is a
// local cancelling marker, not a remote receipt or an encrypted outbox packet.
async function stagePendingFriendWithdrawal({ storage, localProfileId, localRoot, peerProfileId, requestId,
  issueResolution, requireCurrent, now = Date.now }) {
  if (!storage || friendsProfileIdForRoot(localRoot) !== localProfileId || !isId(peerProfileId) ||
      peerProfileId === localProfileId || !isId(requestId) || typeof issueResolution !== 'function' ||
      typeof requireCurrent !== 'function' || typeof now !== 'function') return { status: 'unavailable' };
  const pairs = new FriendsPairStore({ storage, localProfileId });
  const inspect = tx => pairs.readPairFromTransaction(tx, localProfileId, peerProfileId);
  const first = await storage.transaction(async tx => {
    if (!requireCurrent()) return null;
    const existing = await readPendingWithdrawalFromTransaction(tx, { localProfileId, peerProfileId, requestId });
    if (existing) return { existing };
    const snapshot = await inspect(tx);
    const row = snapshot?.pair.requests.find(entry => entry.requestId === requestId &&
      entry.senderProfileId === localProfileId && entry.recipientProfileId === peerProfileId && entry.status === 'pending');
    const at = now();
    if (!row || snapshot.pair.blocked || !isTime(at) || at < snapshot.pair.changedAtMs || at >= row.expiresAtMs) return null;
    const requestProof = await readFriendsRelationshipRequestFromTransaction(tx, { localProfileId, peerProfileId, requestId });
    const prepared = await tx.getState(preparedNamespace, [localProfileId, peerProfileId, 'request', requestId].join('.'));
    if (prepared) prepared.fill(0);
    const verified = requestProof && await verifyPrivateFriendRequest({ proof: requestProof,
      expectedSenderProfileId: localProfileId, expectedRecipientProfileId: peerProfileId,
      pinnedSenderRoot: localRoot, nowMs: at });
    if (!prepared || verified?.status !== 'verified' || verified.request.requestDigest !== row.requestDigest) return null;
    return { snapshot, row, request: verified.request, requestProof, at };
  });
  if (first?.existing) return { status: 'cancelling', requestId };
  if (!first) return { status: 'unavailable' };
  const issued = await issueResolution({ expectedProfileId: localProfileId, request: first.request,
    kind: 'withdraw', issuedAtMs: first.at });
  if (issued?.status !== 'issued-resolution' || !await verifyExact(first.requestProof, issued.proof,
    localProfileId, peerProfileId, localRoot, first.at)) return { status: 'unavailable' };
  let written = false;
  const fence = () => { if (!requireCurrent()) throw new StaleWithdrawal(); };
  try {
    fence();
    return await storage.transaction(async tx => {
      fence();
      const current = await readPendingWithdrawalFromTransaction(tx, { localProfileId, peerProfileId, requestId });
      if (current) return { status: 'cancelling', requestId };
      const snapshot = await inspect(tx);
      const row = snapshot?.pair.requests.find(entry => entry.requestId === requestId &&
        entry.requestDigest === first.row.requestDigest && entry.status === 'pending' &&
        entry.senderProfileId === localProfileId && entry.recipientProfileId === peerProfileId);
      const at = now();
      if (!row || snapshot.peerRoot !== first.snapshot.peerRoot || snapshot.pair.revision !== first.snapshot.pair.revision ||
          !isTime(at) || at < first.at || at >= row.expiresAtMs || !await verifyExact(first.requestProof,
            issued.proof, localProfileId, peerProfileId, localRoot, at)) return { status: 'unavailable' };
      const requestProof = await readFriendsRelationshipRequestFromTransaction(tx, { localProfileId, peerProfileId, requestId });
      const prepared = await tx.getState(preparedNamespace, [localProfileId, peerProfileId, 'request', requestId].join('.'));
      if (prepared) prepared.fill(0);
      if (!prepared || JSON.stringify(requestProof) !== JSON.stringify(first.requestProof)) return { status: 'unavailable' };
      const value = { version: 1, localProfileId, peerProfileId, requestId, requestDigest: row.requestDigest,
        issuedAtMs: issued.proof.issuedAtMs, expiresAtMs: row.expiresAtMs,
        requestProof: first.requestProof, withdrawalProof: issued.proof };
      const bytes = Buffer.from(JSON.stringify(value));
      try { await tx.insertState(pendingNamespace, pendingKey(localProfileId, peerProfileId, requestId), bytes); }
      finally { bytes.fill(0); }
      written = true;
      fence();
      return { status: 'cancelling', requestId };
    }, () => { if (written) fence(); });
  } catch (error) {
    if (error instanceof StaleWithdrawal) return { status: 'unavailable' };
    throw error;
  }
}

function incomingShape(value) {
  if (!Array.isArray(value?.entries) || value.version !== 1 || !isTime(value.observedAtMs) ||
      value.entries.length > maximumIncoming || Reflect.ownKeys(value).length !== 3) return null;
  let previous = '';
  for (const entry of value.entries) {
    if (!exact(entry, incomingFields) || !isId(entry.requestId) || entry.requestId <= previous ||
        !isId(entry.requestDigest) || !isTime(entry.expiresAtMs) ||
        !proofShape(entry.requestProof, entry.withdrawalProof) ||
        entry.requestProof.requestId !== entry.requestId || entry.requestProof.expiresAtMs < entry.expiresAtMs ||
        entry.withdrawalProof.requestDigest !== entry.requestDigest) return null;
    previous = entry.requestId;
  }
  return value;
}
async function readIncoming(tx, localProfileId, senderProfileId) {
  const raw = await tx.getState(incomingNamespace, pairKey(localProfileId, senderProfileId));
  return readCanonical(raw, incomingShape, maximumBytes) ?? { version: 1, observedAtMs: 1, entries: [] };
}

// The future transport must independently authenticate the exact sender
// device and keep that authority through this writer. No Relay ACK can call
// this function on its own. A valid accept on this device remains dominant.
async function rememberReceivedFriendWithdrawalFromTransaction(tx, { storage, localProfileId, localRoot,
  senderProfileId, senderRoot, requestProof, withdrawalProof, nowMs, policy, maximumRequests }) {
  if (!storage || friendsProfileIdForRoot(localRoot) !== localProfileId ||
      friendsProfileIdForRoot(senderRoot) !== senderProfileId || localProfileId === senderProfileId) return { status: 'unavailable' };
  const request = await verifyExact(requestProof, withdrawalProof, senderProfileId, localProfileId, senderRoot, nowMs);
  if (!request) return { status: 'invalid-proof' };
  const pairs = new FriendsPairStore({ storage, localProfileId });
  const snapshot = await pairs.readPairFromTransaction(tx, localProfileId, senderProfileId);
  if (snapshot && (snapshot.peerRoot !== senderRoot || snapshot.pair.blocked)) return { status: 'unavailable' };
  const row = snapshot?.pair.requests.find(entry => entry.requestId === request.requestId);
  if (row && (row.requestDigest !== request.requestDigest || row.senderProfileId !== senderProfileId ||
      row.recipientProfileId !== localProfileId)) return { status: 'conflict' };
  if (row?.status === 'accepted' || snapshot?.pair.friendSinceMs != null) {
    return { status: 'accepted' };
  }
  const record = await readIncoming(tx, localProfileId, senderProfileId);
  if (nowMs < record.observedAtMs) return { status: 'clock-rollback' };
  // A signed request cannot be admitted after its own expiry. Retain every
  // tombstone until then, and prune only under the monotonic observed clock.
  const liveEntries = record.entries.filter(entry => entry.expiresAtMs > nowMs);
  const prior = liveEntries.find(entry => entry.requestId === request.requestId);
  if (prior) return { status: prior.requestDigest === request.requestDigest &&
    JSON.stringify(prior.withdrawalProof) === JSON.stringify(withdrawalProof) ? 'duplicate' : 'conflict' };
  if (liveEntries.length >= maximumIncoming) return { status: 'capacity' };
  if (row?.status === 'pending') {
    const { status, transition } = await planPrivateFriendProof({ store: { readPair: () => snapshot }, localProfileId,
      localRoot, peerProfileId: senderProfileId, actorProfileId: senderProfileId, nowMs, policy, maximumRequests,
      type: 'resolution', proof: withdrawalProof });
    if (status !== 'withdrawn' || !transition || !await pairs.compareAndSetPairFromTransaction(tx, localProfileId,
      senderProfileId, transition.previous, transition.next)) return { status: 'unavailable' };
  } else if (row) return { status: 'closed' };
  const entries = [...liveEntries, { requestId: request.requestId, requestDigest: request.requestDigest,
    expiresAtMs: request.expiresAtMs, requestProof, withdrawalProof }].sort((a, b) => a.requestId.localeCompare(b.requestId));
  const bytes = Buffer.from(JSON.stringify({ version: 1, observedAtMs: nowMs, entries }));
  try { await tx.putState(incomingNamespace, pairKey(localProfileId, senderProfileId), bytes); }
  finally { bytes.fill(0); }
  return { status: row ? 'withdrawn-locally' : 'tombstoned' };
}

async function readReceivedFriendWithdrawalFromTransaction(tx, { localProfileId, senderProfileId,
  senderRoot, requestProof, nowMs }) {
  const record = await readIncoming(tx, localProfileId, senderProfileId);
  if (!isTime(nowMs) || nowMs < record.observedAtMs) throw invalid();
  if (!isId(requestProof?.requestId)) return null;
  const entry = record.entries.find(item => item.requestId === requestProof.requestId);
  if (!entry) return null;
  if (entry.requestDigest !== entry.withdrawalProof.requestDigest ||
      JSON.stringify(entry.requestProof) !== JSON.stringify(requestProof) ||
      !await verifyExact(entry.requestProof, entry.withdrawalProof, senderProfileId, localProfileId, senderRoot, nowMs)) throw invalid();
  return entry;
}

module.exports = { stagePendingFriendWithdrawal, readPendingWithdrawalFromTransaction,
  rememberReceivedFriendWithdrawalFromTransaction, readReceivedFriendWithdrawalFromTransaction };
