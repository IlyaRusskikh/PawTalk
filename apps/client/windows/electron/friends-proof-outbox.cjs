'use strict';

const { createHash } = require('node:crypto');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { planPrivateFriendProof } = require('./friends-proof-service.cjs');

const namespace = 'friends-proof-outbox';
const maxCiphertextBytes = 256 * 1024;
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const proofFields = {
  request: ['requestId', 'senderProfileId', 'senderRoot', 'recipientProfileId', 'issuedAtMs', 'expiresAtMs', 'signature'],
  resolution: ['kind', 'actorProfileId', 'actorRoot', 'requestId', 'requestDigest', 'issuedAtMs', 'signature'],
};

function outboxKey({ localProfileId, peerProfileId, type, requestId }) {
  if (!isId(localProfileId) || !isId(peerProfileId) || localProfileId === peerProfileId || !isId(requestId) ||
      (type !== 'request' && type !== 'resolution')) throw new Error('Invalid Friends outbox scope');
  return [localProfileId, peerProfileId, type, requestId].join('.');
}

function exactProof(type, input) {
  const fields = Object.hasOwn(proofFields, type) ? proofFields[type] : null;
  if (!fields || !input || typeof input !== 'object' || Array.isArray(input)) throw new Error('Invalid Friends outbox proof');
  const proof = {};
  for (const field of fields) {
    const value = input[field];
    if (field.endsWith('Ms') ? !isTime(value) : typeof value !== 'string' || value.length === 0 || value.length > 86) {
      throw new Error('Invalid Friends outbox proof');
    }
    proof[field] = value;
  }
  return Object.freeze(proof);
}

function encode(record) {
  const { envelopeId, proofDigest, requestDigest, revision, crossable, expiresAtMs, ciphertext, routeBinding } = record;
  return Buffer.from(JSON.stringify({ version: routeBinding === undefined ? 1 : 2,
    envelopeId, proofDigest, requestDigest, revision, crossable, expiresAtMs, ciphertext,
    ...(routeBinding === undefined ? {} : { routeBinding }) }));
}

function readRecord(raw) {
  if (raw === null) return null;
  const record = JSON.parse(raw.toString('utf8'));
  const { envelopeId, proofDigest, requestDigest, revision, crossable, expiresAtMs, ciphertext, routeBinding } = record ?? {};
  const versionValid = routeBinding === undefined ? record?.version === 1 : record?.version === 2 && isId(routeBinding);
  if (!versionValid || !isId(envelopeId) || !isId(proofDigest) || !isId(requestDigest) ||
      !isTime(revision) || typeof crossable !== 'boolean' || !isTime(expiresAtMs) ||
      typeof ciphertext !== 'string' || ciphertext.length > Math.ceil(maxCiphertextBytes * 4 / 3)) {
    throw new Error('Invalid Friends outbox record');
  }
  const bytes = Buffer.from(ciphertext, 'base64url');
  if (bytes.length === 0 || bytes.length > maxCiphertextBytes || bytes.toString('base64url') !== ciphertext ||
      !raw.equals(encode(record))) throw new Error('Invalid Friends outbox record');
  return { envelopeId, proofDigest, requestDigest, revision, crossable, expiresAtMs, ciphertext: bytes, routeBinding };
}

function packetDeadline(record, snapshot, scope, nowMs) {
  const pair = snapshot?.pair;
  if (!isTime(nowMs) || !pair || pair.blocked || nowMs < pair.changedAtMs || nowMs >= record.expiresAtMs) return null;
  if (pair.revision === record.revision) return record.expiresAtMs;

  // A valid crossing can be committed while the first copy of our pending
  // request is still queued. Preserve only that exact request through the one
  // transition which accepts both consents, never through closure or removal.
  if (scope.type !== 'request' || !record.crossable || pair.revision !== record.revision + 1 ||
      pair.friendSinceMs === null) return null;
  const accepted = pair.requests.find(row => row.requestId === scope.requestId && row.requestDigest === record.requestDigest &&
    row.status === 'accepted' && row.senderProfileId === scope.localProfileId);
  const opposite = pair.requests.find(row => row.status === 'accepted' && row.senderProfileId === scope.peerProfileId);
  if (!accepted || !opposite) return null;
  const deadline = Math.min(record.expiresAtMs, opposite.expiresAtMs);
  return nowMs < deadline ? deadline : null;
}

// Main only. The caller holds the authority lease outside the SQLite writer
// and keeps it until staging and commit have settled.
// Authorization of a prior pending request and any remote prekey or route
// lookup finish during planning. The sealer may only use local work and the
// supplied transaction for any crypto state writes. Transport runs separately.
async function stageOutgoingFriendProof({ storage, input, envelopeId, expectedPairRevision, authorityExpiresAtMs,
  sealPacket, requireCurrent, routeBinding, now = Date.now }) {
  const proof = exactProof(input.type, input.proof);
  const scope = Object.freeze({ localProfileId: input.localProfileId, peerProfileId: input.peerProfileId,
    type: input.type, requestId: proof.requestId });
  const key = outboxKey(scope);
  const planInput = {
    ...input, ...scope, actorProfileId: scope.localProfileId, proof,
    admission: input.admission && Object.freeze({ ...input.admission }),
  };
  if (!isId(envelopeId) || (routeBinding !== undefined && !isId(routeBinding)) || !Number.isSafeInteger(expectedPairRevision) || expectedPairRevision < 0 ||
      !isTime(authorityExpiresAtMs) || typeof sealPacket !== 'function' || typeof requireCurrent !== 'function') {
    throw new Error('Invalid Friends outbox intent');
  }
  const store = new FriendsPairStore({ storage, localProfileId: scope.localProfileId });
  const proofDigest = createHash('sha256').update(JSON.stringify(proof)).digest('hex');
  const started = now();
  function live(deadline) {
    if (requireCurrent() !== true) return false;
    const time = now();
    return isTime(time) && time >= started && time < deadline;
  }
  if (!isTime(started) || !live(authorityExpiresAtMs)) return { status: 'authority-expired' };

  async function replay(tx) {
    const record = readRecord(await tx.getState(namespace, key));
    if (!record) return null;
    if (record.envelopeId !== envelopeId || record.proofDigest !== proofDigest || record.routeBinding !== routeBinding ||
        record.revision - 1 !== expectedPairRevision) return { status: 'outbox-conflict' };
    const snapshot = await store.readPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId);
    const deadline = packetDeadline(record, snapshot, scope, now());
    return deadline !== null && live(Math.min(deadline, authorityExpiresAtMs))
      ? { status: 'already-staged', envelopeId } : { status: 'outbox-unavailable' };
  }
  const existing = await storage.transaction(replay);
  if (existing) return existing;

  const { status, transition } = await planPrivateFriendProof({ ...planInput, store, nowMs: started });
  if (!transition) {
    return (await storage.transaction(replay)) ?? { status };
  }
  if ((transition.previous?.pair.revision ?? 0) !== expectedPairRevision) return { status: 'storage-conflict' };
  const request = transition.next.pair.requests.find(row => row.requestId === scope.requestId);
  if (!request) throw new Error('Missing Friends outbox request');
  const priorConsent = status === 'friends' && transition.previous?.pair.requests.find(row => row.status === 'pending');
  const expiresAtMs = priorConsent ? Math.min(request.expiresAtMs, priorConsent.expiresAtMs) : request.expiresAtMs;
  // A renewable local work lease is a gate for this transaction, not a
  // permanent deadline on the stored request or its subsequent transport.
  const commitDeadline = Math.min(expiresAtMs, authorityExpiresAtMs);
  if (!live(commitDeadline)) return { status: 'authority-expired' };

  return storage.transaction(async tx => {
    if (!live(commitDeadline)) return { status: 'authority-expired' };
    const raced = await replay(tx);
    if (raced) return raced;
    if (!await store.compareAndSetPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId,
      transition.previous, transition.next)) return { status: 'storage-conflict' };
    if (!live(commitDeadline)) throw new Error('Friends authority expired before sealing');
    const ciphertext = await sealPacket({ tx, ...scope, envelopeId, proof, requestDigest: request.requestDigest, expiresAtMs });
    if (!Buffer.isBuffer(ciphertext) || ciphertext.length === 0 || ciphertext.length > maxCiphertextBytes) {
      throw new Error('Invalid encrypted Friends packet');
    }
    await tx.insertState(namespace, key, encode({
      envelopeId, proofDigest, requestDigest: request.requestDigest, revision: transition.next.pair.revision,
      crossable: scope.type === 'request' && request.status === 'pending', expiresAtMs, ciphertext: ciphertext.toString('base64url'),
      routeBinding,
    }));
    if (!live(commitDeadline)) throw new Error('Friends authority expired before staging completed');
    return { status: 'staged', envelopeId };
  });
}

// Return only the exact durable packet for a still-current local pair revision.
// The transport must hold and revalidate its own live admission before sending.
async function readOutgoingFriendPacketFromTransaction(tx, { storage, scope, envelopeId, routeBinding, now = Date.now }) {
  const key = outboxKey(scope);
  const { localProfileId, peerProfileId } = scope;
  if (!isId(envelopeId) || (routeBinding !== undefined && !isId(routeBinding))) throw new Error('Invalid Friends outbox envelope');
  const store = new FriendsPairStore({ storage, localProfileId });
  const record = readRecord(await tx.getState(namespace, key));
  if (!record || record.envelopeId !== envelopeId || record.routeBinding !== routeBinding) return null;
  const snapshot = await store.readPairFromTransaction(tx, localProfileId, peerProfileId);
  const expiresAtMs = packetDeadline(record, snapshot, scope, now());
  if (expiresAtMs === null) return null;
  return { envelopeId, ciphertext: record.ciphertext, expiresAtMs };
}

async function readOutgoingFriendPacket(args) {
  return args.storage.transaction(tx => readOutgoingFriendPacketFromTransaction(tx, args));
}

module.exports = { stageOutgoingFriendProof, readOutgoingFriendPacket, readOutgoingFriendPacketFromTransaction };
