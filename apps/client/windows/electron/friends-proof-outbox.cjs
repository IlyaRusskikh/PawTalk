'use strict';

const { createHash } = require('node:crypto');
const { readDirectConsentRoute, stageAcceptedConsentFromTransaction } = require('./friends-accepted-consent.cjs');
const { firstContactReturnBinding, readFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { planPrivateFriendProof } = require('./friends-proof-service.cjs');

const namespace = 'friends-proof-outbox';
const relayAcceptedNamespace = 'friends-resolution-accepted';
const maxResolutionPeersPerPage = 8;
const maxResolutionReadsPerPage = 12;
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
  sealPacket, requireCurrent, routeBinding, directConsentRoute, requireSelectedConsentRoute = false,
  allowInitialReturnSelection = false, localDeviceId, readPendingDeadline, now = Date.now }) {
  const proof = exactProof(input.type, input.proof);
  const scope = Object.freeze({ localProfileId: input.localProfileId, peerProfileId: input.peerProfileId,
    type: input.type, requestId: proof.requestId });
  const key = outboxKey(scope);
  const canStageConsent = scope.type === 'resolution' && proof.kind === 'accept' && isId(localDeviceId) && isId(routeBinding);
  const selectedConsentRoute = canStageConsent && !requireSelectedConsentRoute ? readDirectConsentRoute(directConsentRoute) : null;
  const planInput = {
    ...input, ...scope, actorProfileId: scope.localProfileId, proof,
    admission: input.admission && Object.freeze({ ...input.admission }),
  };
  if (!isId(envelopeId) || (routeBinding !== undefined && !isId(routeBinding)) || !Number.isSafeInteger(expectedPairRevision) || expectedPairRevision < 0 ||
      !isTime(authorityExpiresAtMs) || typeof sealPacket !== 'function' || typeof requireCurrent !== 'function' ||
      typeof requireSelectedConsentRoute !== 'boolean') {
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

  const authorizePending = readPendingDeadline
    ? pending => storage.transaction(async tx => (await readPendingDeadline(tx, pending)) !== null)
    : planInput.authorizePending;
  const { status, transition } = await planPrivateFriendProof({ ...planInput, store, nowMs: started, authorizePending });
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
  let commitDeadline = Math.min(expiresAtMs, authorityExpiresAtMs);
  let written = false;
  if (!live(commitDeadline)) return { status: 'authority-expired' };

  return storage.transaction(async tx => {
    if (!live(commitDeadline)) return { status: 'authority-expired' };
    const raced = await replay(tx);
    if (raced) return raced;
    if (priorConsent && readPendingDeadline) {
      const deadline = await readPendingDeadline(tx, priorConsent);
      if (deadline === null) return { status: 'pending-admission-required' };
      commitDeadline = Math.min(commitDeadline, deadline);
      if (!live(commitDeadline)) return { status: 'authority-expired' };
    }
    if (!await store.compareAndSetPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId,
      transition.previous, transition.next)) return { status: 'storage-conflict' };
    if (!live(commitDeadline)) throw new Error('Friends authority expired before sealing');
    const ciphertext = await sealPacket({ tx, ...scope, envelopeId, proof, requestDigest: request.requestDigest, expiresAtMs,
      crossing: scope.type === 'request' && Boolean(priorConsent) });
    if (!Buffer.isBuffer(ciphertext) || ciphertext.length === 0 || ciphertext.length > maxCiphertextBytes) {
      throw new Error('Invalid encrypted Friends packet');
    }
    await tx.insertState(namespace, key, encode({
      envelopeId, proofDigest, requestDigest: request.requestDigest, revision: transition.next.pair.revision,
      crossable: scope.type === 'request' && request.status === 'pending', expiresAtMs, ciphertext: ciphertext.toString('base64url'),
      routeBinding,
    }));
    if (status === 'friends' && canStageConsent && (requireSelectedConsentRoute || selectedConsentRoute)) {
      const nowMs = now();
      const locator = await readFirstContactReturnFromTransaction(tx, { ...scope, direction: 'incoming', localDeviceId }, nowMs);
      if (locator && firstContactReturnBinding(locator) === routeBinding) {
        await stageAcceptedConsentFromTransaction(tx, { selectedRoute: selectedConsentRoute, requireSelectedConsentRoute,
          allowInitialReturnSelection, locator, proof, pair: transition.next.pair, nowMs, expiresAtMs });
      }
    }
    if (!live(commitDeadline)) throw new Error('Friends authority expired before staging completed');
    written = true;
    return { status: 'staged', envelopeId };
  }, () => {
    if (written && !live(commitDeadline)) throw new Error('Friends authority expired before outbox commit');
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

function resolutionAcceptanceMarker(record) {
  return Buffer.from(record.proofDigest + record.routeBinding, 'hex');
}

async function listPendingFriendResolutions({ storage, localProfileId, localDeviceId, nowMs, cursor = null }) {
  const resume = cursor && typeof cursor === 'object' ? cursor : null;
  if (!isId(localProfileId) || !isId(localDeviceId) || !isTime(nowMs) ||
      (resume ? !isId(resume.peerProfileId) || (resume.afterRequestId !== '' && !isId(resume.afterRequestId))
        : cursor !== null && !isId(cursor))) {
    throw new Error('Invalid pending Friends responses scope');
  }
  const pairs = new FriendsPairStore({ storage, localProfileId });
  return storage.transaction(async tx => {
    const before = resume?.peerProfileId ?? cursor ?? '';
    const preceding = await tx.listFriendsPairPeers(localProfileId, before, maxResolutionPeersPerPage + 1);
    const peers = resume ? [resume.peerProfileId, ...preceding] : preceding;
    const items = [];
    let reads = 0;
    for (const peerProfileId of peers.slice(0, maxResolutionPeersPerPage)) {
      const snapshot = await pairs.readPairFromTransaction(tx, localProfileId, peerProfileId);
      if (!snapshot || snapshot.pair.blocked) continue;
      let afterRequestId = resume?.peerProfileId === peerProfileId ? resume.afterRequestId : '';
      for (const { requestId, requestDigest, recipientProfileId, status, expiresAtMs } of snapshot.pair.requests) {
        if (requestId <= afterRequestId || recipientProfileId !== localProfileId || nowMs >= expiresAtMs ||
            (status !== 'accepted' && status !== 'declined')) continue;
        if (reads >= maxResolutionReadsPerPage) {
          return { items, nextCursor: { peerProfileId, afterRequestId } };
        }
        afterRequestId = requestId;
        reads++;
        const scope = { localProfileId, peerProfileId, requestId, type: 'resolution' };
        const key = outboxKey(scope);
        const record = readRecord(await tx.getState(namespace, key));
        if (!record?.routeBinding || record.envelopeId !== requestId || record.requestDigest !== requestDigest ||
            packetDeadline(record, snapshot, scope, nowMs) === null) continue;
        const accepted = await tx.getState(relayAcceptedNamespace, key);
        if (accepted !== null) {
          if (!accepted.equals(resolutionAcceptanceMarker(record))) throw new Error('Invalid Friends response settlement');
          continue;
        }
        const locator = await readFirstContactReturnFromTransaction(tx, {
          direction: 'incoming', localProfileId, localDeviceId, peerProfileId, requestId,
        }, nowMs);
        if (!locator || firstContactReturnBinding(locator) !== record.routeBinding) continue;
        items.push({ peerProfileId, requestId, expiresAtMs: record.expiresAtMs });
        break;
      }
    }
    return { items, nextCursor: peers.length > maxResolutionPeersPerPage ? peers[maxResolutionPeersPerPage - 1] : null };
  });
}

// Called only after authenticated Relay acceptance of the exact prepared reply.
async function markFriendResolutionRelayAccepted({ storage, localProfileId, peerProfileId, requestId, routeBinding }) {
  if (!isId(routeBinding)) throw new Error('Invalid Friends response settlement');
  const scope = { localProfileId, peerProfileId, requestId, type: 'resolution' };
  const key = outboxKey(scope);
  return storage.transaction(async tx => {
    const record = readRecord(await tx.getState(namespace, key));
    if (record?.routeBinding !== routeBinding || record.envelopeId !== requestId) return false;
    const marker = resolutionAcceptanceMarker(record);
    const existing = await tx.getState(relayAcceptedNamespace, key);
    if (existing === null) await tx.insertState(relayAcceptedNamespace, key, marker);
    else if (!existing.equals(marker)) throw new Error('Invalid Friends response settlement');
    return true;
  });
}

module.exports = { stageOutgoingFriendProof, readOutgoingFriendPacket, readOutgoingFriendPacketFromTransaction,
  listPendingFriendResolutions, markFriendResolutionRelayAccepted };
