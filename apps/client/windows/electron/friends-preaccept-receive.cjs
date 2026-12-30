'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readFriendsRelationshipRequestFromTransaction } = require('./friends-relationship-proof.cjs');
const { rememberReceivedFriendWithdrawalFromTransaction } = require('./friends-request-withdraw-pending.cjs');
const { verifyPrivateFriendRequest, verifyPrivateFriendResolution } = require('./friends-request-proof.cjs');
const { verifyVersionedRequest } = require('./friends-request-versioned.cjs');
const { applyShadowRequesterDecisionAckFromTransaction,
  readShadowDecisionRecordFromTransaction } = require('./friends-preaccept-decision-authority-prototype.cjs');
const { verifyDeadlineRevision, applyDeadlineEvent } = require('./friends-preaccept-deadline-prototype.cjs');
const { verifyPreacceptWithdrawalV2 } = require('./friends-preaccept-withdraw-v2.cjs');
const { applyVerifiedPreacceptWithdrawalV2FromTransaction } = require('./friends-preaccept-withdraw-v2-state.cjs');
const { preparePreacceptReceipt, verifyPreacceptReceipt } = require('./friends-preaccept-receipt.cjs');
const { eventBinding, eventPlaintextBytes } = require('./friends-preaccept-event-frame.cjs');

const receivedNamespace = 'friends-preaccept-received-v1';
const receivedIndexNamespace = 'friends-preaccept-recv-index-v1';
const deadlineNamespace = 'friends-preaccept-deadline-v1';
const plaintextBytes = 2048;
const maxCiphertextBytes = 3072;
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const tick = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const scopeFields = ['localProfileId', 'localDeviceId', 'peerProfileId', 'peerDeviceId',
  'relayId', 'generationId', 'requestId'];
const eventFields = ['version', 'type', 'binding', 'proof'];
const outcomeFields = ['version', 'eventDigest', 'eventId', 'kind', 'packetDigest', 'packet', 'proof'];
const packetFields = ['recipientId', 'recipientDeviceId', 'requestId', 'envelopeId', 'expiresAtMs', 'ciphertext'];
const withdrawalFields = ['kind', 'actorProfileId', 'actorRoot', 'requestId', 'requestDigest', 'issuedAtMs', 'signature'];
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function receiveKey(scope, eventId) {
  if (!exact(scope, scopeFields) || !scopeFields.every(field => hex(scope[field])) ||
      scope.localProfileId === scope.peerProfileId || !hex(eventId)) throw new Error('Invalid preaccept receive scope');
  return compactKey('received', [...scopeFields.map(field => scope[field]), eventId]);
}
function compactKey(kind, fields) {
  return createHash('sha256').update('pawtalk-friends-preaccept-receive-state-v1\x00')
    .update(kind).update('\x00').update(JSON.stringify(fields)).digest('hex');
}
function deadlineKey(scope) { return compactKey('deadline', [scope.localProfileId, scope.peerProfileId, scope.requestId]); }
function receivedIndexKey(scope) { return compactKey('index', scopeFields.map(field => scope[field])); }
function digest(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
function deviceIdForKey(value) {
  if (typeof value !== 'string') return null;
  const raw = Buffer.from(value, 'base64url');
  return raw.length === 32 && raw.toString('base64url') === value ? digest(raw) : null;
}

function readCanonical(raw, fields, limit) {
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 1 || raw.length > limit) throw new Error();
    const value = JSON.parse(utf8.decode(raw));
    if (!exact(value, fields) || !raw.equals(Buffer.from(JSON.stringify(value)))) throw new Error();
    return value;
  } catch { throw new Error('Invalid protected preaccept receive state'); }
  finally { raw.fill(0); }
}

function readReceived(raw, scope, eventId) {
  const record = readCanonical(raw, outcomeFields, 10_000);
  if (!record) return null;
  const packet = record.packet;
  if (record.version !== 1 || !hex(record.eventDigest) || record.eventId !== eventId ||
      !['shorten', 'withdraw', 'handoff-ack'].includes(record.kind) || !hex(record.packetDigest) ||
      !exact(packet, packetFields) || packet.recipientId !== scope.peerProfileId ||
      packet.recipientDeviceId !== scope.peerDeviceId || packet.requestId !== eventId ||
      !hex(packet.envelopeId) || !tick(packet.expiresAtMs) ||
      typeof packet.ciphertext !== 'string') throw new Error('Invalid protected preaccept receipt');
  const ciphertext = Buffer.from(packet.ciphertext, 'base64url');
  if (ciphertext.length < 2 || ciphertext.length > maxCiphertextBytes ||
      digest(ciphertext) !== record.packetDigest ||
      ciphertext.toString('base64url') !== packet.ciphertext) throw new Error('Invalid protected preaccept receipt');
  return { ...record, packet: { ...packet, ciphertext } };
}

async function readCommittedPreacceptReceiptFromTransaction(tx, scope, eventId) {
  if (!tx || typeof tx.getState !== 'function') throw new Error('Invalid protected preaccept receipt reader');
  const record = readReceived(await tx.getState(receivedNamespace, receiveKey(scope, eventId)), scope, eventId);
  if (!record) return null;
  const index = readIndex(await tx.getState(receivedIndexNamespace, receivedIndexKey(scope)));
  if (!index.includes(eventId)) throw new Error('Incomplete protected preaccept receive index');
  return record.packet;
}

async function readCommittedPreacceptEventFromTransaction(tx, scope, eventId) {
  if (!tx || typeof tx.getState !== 'function') throw new Error('Invalid protected preaccept event reader');
  const record = readReceived(await tx.getState(receivedNamespace, receiveKey(scope, eventId)), scope, eventId);
  if (!record) return null;
  const index = readIndex(await tx.getState(receivedIndexNamespace, receivedIndexKey(scope)));
  if (!index.includes(eventId)) throw new Error('Incomplete protected preaccept receive index');
  return record;
}

async function saveEarlyPreacceptEventFromTransaction(tx, { scope, eventId, eventDigest,
  kind, packet, proof, localDeviceKey, nowMs }) {
  const key = receiveKey(scope, eventId);
  if (!['shorten', 'withdraw'].includes(kind) || !hex(eventDigest) ||
      !Buffer.isBuffer(packet?.ciphertext) || packet.ciphertext.length < 2 ||
      packet.ciphertext.length > maxCiphertextBytes) throw new Error('Invalid early preaccept receipt');
  const expected = { requesterProfileId: scope.peerProfileId, requesterDeviceId: scope.peerDeviceId,
    recipientProfileId: scope.localProfileId, recipientDeviceId: scope.localDeviceId,
    relayId: scope.relayId, generationId: scope.generationId, requestId: scope.requestId,
    eventId, receiptId: packet.envelopeId, requestDigest: proof.requestDigest,
    eventDigest, expiresAtMs: packet.expiresAtMs };
  if (packet.recipientId !== scope.peerProfileId || packet.recipientDeviceId !== scope.peerDeviceId ||
      packet.requestId !== eventId || !verifyPreacceptReceipt({ proof, expected,
        deviceKey: localDeviceKey, nowMs, eventKind: kind })) throw new Error('Invalid signed early receipt');
  const index = readIndex(await tx.getState(receivedIndexNamespace, receivedIndexKey(scope)));
  if (index.includes(eventId) || await tx.getState(receivedNamespace, key) !== null || index.length >= 8) {
    throw new Error('Early preaccept receipt conflict');
  }
  const record = Buffer.from(JSON.stringify({ version: 1, eventDigest, eventId, kind,
    packetDigest: digest(packet.ciphertext), packet: { ...packet,
      ciphertext: packet.ciphertext.toString('base64url') }, proof }));
  try { await tx.insertState(receivedNamespace, key, record); }
  finally { record.fill(0); }
  await tx.putState(receivedIndexNamespace, receivedIndexKey(scope),
    Buffer.from(JSON.stringify({ version: 1, events: [...index, eventId] })));
}

async function saveEarlyPreacceptDeadlineFromTransaction(tx, scope, request, verified, nowMs) {
  const prior = readDeadline(await tx.getState(deadlineNamespace, deadlineKey(scope)), request);
  if (prior && nowMs < prior.observedAtMs) throw new Error('Preaccept deadline clock rollback');
  const next = applyDeadlineEvent({ request, state: prior, verified, nowMs });
  if (!next) throw new Error('Early preaccept deadline is not current');
  const record = Buffer.from(JSON.stringify({ version: 1, requestDigest: request.requestDigest,
    revision: next.revision, expiresAtMs: next.expiresAtMs, observedAtMs: nowMs }));
  try { await tx.putState(deadlineNamespace, deadlineKey(scope), record); }
  finally { record.fill(0); }
  return next;
}

function readIndex(raw) {
  if (raw === null) return [];
  const record = readCanonical(raw, ['version', 'events'], 640);
  if (record.version !== 1 || !Array.isArray(record.events) || record.events.length > 8 ||
      record.events.some(eventId => !hex(eventId)) ||
      new Set(record.events).size !== record.events.length) throw new Error('Invalid protected preaccept receive index');
  return record.events;
}

function readDeadline(raw, request) {
  const record = readCanonical(raw, ['version', 'requestDigest', 'revision', 'expiresAtMs', 'observedAtMs'], 256);
  if (!record) return null;
  if (record.version !== 1 || record.requestDigest !== request.requestDigest ||
      !tick(record.revision) || !tick(record.expiresAtMs) || !tick(record.observedAtMs) ||
      record.expiresAtMs >= request.expiresAtMs) throw new Error('Invalid protected preaccept deadline');
  return record;
}

async function readPreacceptDeadlineFromTransaction(tx, scope, request) {
  receiveKey(scope, '0'.repeat(64));
  if (!tx || !request || request.requestId !== scope.requestId || !hex(request.requestDigest)) {
    throw new Error('Invalid preaccept deadline lookup');
  }
  return readDeadline(await tx.getState(deadlineNamespace, deadlineKey(scope)), request);
}

function decodePaddedEvent(plaintext, scope, eventId) {
  if (!Buffer.isBuffer(plaintext) || plaintext.length !== eventPlaintextBytes) return null;
  try {
    const value = JSON.parse(utf8.decode(plaintext));
    if (!exact(value, eventFields) || value.version !== 2 || value.type !== 'preaccept-event' ||
        value.binding !== eventBinding({ relayId: scope.relayId, generationId: scope.generationId,
          senderId: scope.peerProfileId, senderDeviceId: scope.peerDeviceId,
          recipientId: scope.localProfileId, recipientDeviceId: scope.localDeviceId,
          requestId: scope.requestId, eventId })) return null;
    const encoded = Buffer.from(JSON.stringify(value));
    if (encoded.length > eventPlaintextBytes || !plaintext.subarray(0, encoded.length).equals(encoded) ||
        plaintext.subarray(encoded.length).some(byte => byte !== 0x20)) return null;
    return value;
  } catch { return null; }
}

function paddedReceipt(proof) {
  const raw = Buffer.from(JSON.stringify({ version: 1, type: 'preaccept-receipt', proof }));
  try {
    if (raw.length > plaintextBytes) throw new Error('Preaccept receipt exceeds fixed plaintext size');
    const result = Buffer.alloc(plaintextBytes, 0x20);
    raw.copy(result);
    return result;
  } finally { raw.fill(0); }
}

// Qualified active Signal session only. PreKey continuation is accepted only
// when the original request has already established the same current session;
// the binding forbids claiming or consuming a new prekey in this path.
function createPreacceptSignalReceiver({ api, local, peer }) {
  const bind = createDMSignalBinding({ api, local, peer, continueExistingSession: true });
  return async ({ tx, scope, eventId, receiptId, ciphertext, plaintext }) => {
    const signal = bind(tx);
    if (!await signal.hasCurrentSession() || ![api.CiphertextMessageType.PreKey,
      api.CiphertextMessageType.Whisper].includes(ciphertext[0])) {
      throw new Error('Preaccept receive requires an active Signal continuation');
    }
    const opened = await signal.decryptMessage({ senderProfileId: scope.peerProfileId,
      senderDeviceId: scope.peerDeviceId, recipientProfileId: scope.localProfileId,
      recipientDeviceId: scope.localDeviceId, envelopeId: eventId }, ciphertext,
    { requireExistingSession: true });
    if (!Buffer.isBuffer(opened)) throw new Error('Invalid preaccept Signal plaintext');
    let sealed;
    try {
      sealed = await plaintext(opened);
    } finally { opened.fill(0); }
    if (!Buffer.isBuffer(sealed) || sealed.length !== plaintextBytes) {
      throw new Error('Invalid preaccept receipt plaintext');
    }
    try {
      const wire = await signal.encryptMessage({ senderProfileId: scope.localProfileId,
        senderDeviceId: scope.localDeviceId, recipientProfileId: scope.peerProfileId,
        recipientDeviceId: scope.peerDeviceId, envelopeId: receiptId }, sealed,
      { requireWhisper: true });
      if (!Buffer.isBuffer(wire) || wire[0] !== api.CiphertextMessageType.Whisper) {
        throw new Error('Preaccept receipt requires an active Whisper session');
      }
      return wire;
    } finally { sealed.fill(0); }
  };
}

// The caller holds current pinned Relay, roster and exact device authority
// through this protected writer. It must not issue transport ACK on failure.
// signReceipt uses the local roster's Ed25519 device key; the resulting proof
// is verified again before committing any Signal or relationship mutation.
async function commitPreacceptEventAndReceipt({ storage, scope, eventId, expiresAtMs, ciphertext,
  localRoot, senderRoot, localDeviceKey, openAndSeal, signReceipt, requireCurrent,
  verifySenderDevice, verifyRecipientDevice, checkpoint,
  policy, maximumRequests, now = Date.now, newId = () => randomBytes(32).toString('hex') }) {
  const key = receiveKey(scope, eventId);
  if (typeof storage?.transaction !== 'function' || typeof openAndSeal !== 'function' ||
      typeof signReceipt !== 'function' || typeof requireCurrent !== 'function' ||
      !tick(expiresAtMs) || !Buffer.isBuffer(ciphertext) || ciphertext.length < 2 ||
      ciphertext.length > maxCiphertextBytes || !localRoot || !senderRoot || !localDeviceKey) {
    throw new Error('Invalid preaccept receive input');
  }
  if (friendsProfileIdForRoot(localRoot) !== scope.localProfileId ||
      deviceIdForKey(localDeviceKey) !== scope.localDeviceId) {
    throw new Error('Invalid local preaccept identity');
  }
  const bytes = Buffer.from(ciphertext);
  const eventDigest = digest(bytes);
  const operationDigest = digest(Buffer.from(JSON.stringify([scope, eventId, eventDigest, expiresAtMs])));
  try {
    const outcome = await storage.transaction(async tx => {
      const observedAtMs = now();
      if (!tick(observedAtMs) || observedAtMs >= expiresAtMs || !requireCurrent()) {
        return { status: 'unavailable' };
      }
      const requestProof = await readFriendsRelationshipRequestFromTransaction(tx, {
        localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId, requestId: scope.requestId,
      });
      const snapshot = await new FriendsPairStore({ storage, localProfileId: scope.localProfileId })
        .readPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId);
      if (!requestProof || !snapshot || snapshot.peerRoot !== senderRoot || snapshot.pair.blocked) {
        return { status: 'deferred' };
      }
      const original = await verifyVersionedRequest({ proof: requestProof,
        expectedSenderProfileId: scope.peerProfileId, expectedRecipientProfileId: scope.localProfileId,
        pinnedSenderRoot: senderRoot, nowMs: observedAtMs,
        verifySenderDevice, verifyRecipientDevice });
      if (original.status !== 'verified' || original.request.requestId !== scope.requestId ||
          original.request.expiresAtMs !== expiresAtMs) return { status: 'deferred' };
      const index = readIndex(await tx.getState(receivedIndexNamespace, receivedIndexKey(scope)));
      const existing = readReceived(await tx.getState(receivedNamespace, key), scope, eventId);
      if (existing) {
        if (!index.includes(eventId)) throw new Error('Incomplete protected preaccept receive index');
        if (existing.eventDigest !== eventDigest || existing.packet.expiresAtMs !== expiresAtMs) {
          return { status: 'conflict' };
        }
        const expected = { requesterProfileId: scope.peerProfileId, requesterDeviceId: scope.peerDeviceId,
          recipientProfileId: scope.localProfileId, recipientDeviceId: scope.localDeviceId,
          relayId: scope.relayId, generationId: scope.generationId, requestId: scope.requestId,
          eventId, receiptId: existing.packet.envelopeId,
          requestDigest: original.request.requestDigest, eventDigest, expiresAtMs };
        if (!verifyPreacceptReceipt({ proof: existing.proof, expected, deviceKey: localDeviceKey,
          nowMs: observedAtMs, eventKind: existing.kind })) throw new Error('Invalid protected preaccept receipt proof');
        return { status: 'already-committed', packet: existing.packet, proof: existing.proof,
          kind: existing.kind, request: original.request };
      }
      if (index.includes(eventId)) throw new Error('Incomplete protected preaccept receive index');
      if (index.length >= 8) return { status: 'capacity' };
      const receiptId = newId();
      if (!hex(receiptId) || receiptId === eventId) throw new Error('Invalid preaccept receipt ID');
      let proof;
      let outcome;
      let kind;
      const sealed = await openAndSeal({ tx, scope, eventId, receiptId, ciphertext: bytes,
        plaintext: async opened => {
          const event = decodePaddedEvent(opened, scope, eventId);
          if (!event) throw new Error('Invalid preaccept event plaintext');
          kind = event.proof?.kind;
          const currentMs = now();
          if (!tick(currentMs) || currentMs < observedAtMs || currentMs >= expiresAtMs || !requireCurrent()) {
            throw new Error('Preaccept receive authority expired');
          }
          const row = snapshot.pair.requests.find(item => item.requestId === scope.requestId &&
            item.requestDigest === original.request.requestDigest &&
            item.senderProfileId === scope.peerProfileId && item.recipientProfileId === scope.localProfileId);
          if (!row) throw new Error('Preaccept request is not current');
          if (event.proof?.version === 2 && event.proof.kind === 'withdraw') {
            if (original.request.version !== 2) throw new Error('V2 preaccept withdrawal has no v2 request');
            const verified = await verifyPreacceptWithdrawalV2({ request: original.request,
              proof: event.proof, pinnedSenderRoot: senderRoot, nowMs: currentMs,
              verifySenderDevice });
            if (verified.status !== 'verified') throw new Error('Invalid v2 preaccept withdrawal');
            if (row.status === 'accepted' || snapshot.pair.friendSinceMs !== null) outcome = 'accepted';
            else if (row.status !== 'pending') outcome = 'ignored';
            else {
              const result = await applyVerifiedPreacceptWithdrawalV2FromTransaction(tx, {
                storage, scope, request: original.request, verified, nowMs: currentMs });
              if (result.status !== 'withdrawn-locally') {
                throw new Error('V2 preaccept withdrawal rejected: ' + result.status);
              }
              outcome = 'closed';
            }
          } else if (exact(event.proof, withdrawalFields) && event.proof.kind === 'withdraw') {
            const checked = await verifyPrivateFriendResolution({ request: original.request,
              proof: event.proof, pinnedActorRoot: senderRoot, nowMs: currentMs });
            if (checked.status !== 'verified' || checked.event.kind !== 'withdraw') {
              throw new Error('Invalid preaccept withdrawal proof');
            }
            const result = await rememberReceivedFriendWithdrawalFromTransaction(tx, { storage,
              localProfileId: scope.localProfileId, localRoot, senderProfileId: scope.peerProfileId,
              senderRoot, requestProof, withdrawalProof: event.proof, nowMs: currentMs,
              policy, maximumRequests });
            if (['tombstoned', 'withdrawn-locally', 'duplicate'].includes(result.status)) outcome = 'closed';
            else if (result.status === 'accepted') outcome = 'accepted';
            else if (result.status === 'closed') outcome = 'ignored';
            else throw new Error('Preaccept withdrawal rejected: ' + result.status);
          } else if (event.proof?.kind === 'handoff-ack') {
            if (original.request.version !== 2 || row.status !== 'pending' ||
                typeof checkpoint?.prepareHandoffAck !== 'function') {
              throw new Error('V2 handoff ACK checkpoint unavailable');
            }
            const decisionScope = { localProfileId: scope.localProfileId,
              peerProfileId: scope.peerProfileId, requestId: scope.requestId,
              requestDigest: original.request.requestDigest };
            const decisionRecord = await readShadowDecisionRecordFromTransaction(tx, decisionScope);
            const prepared = await checkpoint.prepareHandoffAck({ request: original.request,
              record: decisionRecord, operationDigest });
            if (prepared.decision !== 'prepared') throw new Error('V2 handoff ACK checkpoint ambiguous');
            const applied = await applyShadowRequesterDecisionAckFromTransaction(tx, {
              scope: decisionScope, request: original.request, proof: event.proof, nowMs: currentMs });
            if (applied.status !== 'recorded') throw new Error('V2 handoff ACK rejected: ' + applied.status);
            outcome = 'acknowledged';
          } else {
            const verified = verifyDeadlineRevision({ request: original.request, proof: event.proof,
              pinnedSenderRoot: senderRoot, nowMs: currentMs });
            if (!verified) throw new Error('Invalid preaccept deadline proof');
            if (row.status === 'accepted' || snapshot.pair.friendSinceMs !== null) outcome = 'accepted';
            else if (row.status !== 'pending') outcome = 'ignored';
            else {
              const prior = readDeadline(await tx.getState(deadlineNamespace, deadlineKey(scope)), original.request);
              if (prior && currentMs < prior.observedAtMs) throw new Error('Preaccept deadline clock rollback');
              const next = applyDeadlineEvent({ request: original.request, state: prior,
                verified, nowMs: currentMs });
              if (!next) outcome = 'ignored';
              else {
                outcome = 'shortened';
                const record = Buffer.from(JSON.stringify({ version: 1, requestDigest: original.request.requestDigest,
                  revision: next.revision, expiresAtMs: next.expiresAtMs, observedAtMs: currentMs }));
                try { await tx.putState(deadlineNamespace, deadlineKey(scope), record); }
                finally { record.fill(0); }
              }
            }
          }
          const value = { version: 1, requesterProfileId: scope.peerProfileId,
            requesterDeviceId: scope.peerDeviceId, recipientProfileId: scope.localProfileId,
            recipientDeviceId: scope.localDeviceId, relayId: scope.relayId,
            generationId: scope.generationId, requestId: scope.requestId,
            eventId, receiptId, requestDigest: original.request.requestDigest,
            eventDigest, outcome, issuedAtMs: currentMs, expiresAtMs };
          const prepared = preparePreacceptReceipt(value);
          if (!prepared) throw new Error('Invalid preaccept receipt');
          const signature = await signReceipt(prepared.frame);
          proof = { ...value, signature };
          const expected = Object.fromEntries(Object.entries(value).filter(([field]) =>
            !['version', 'outcome', 'issuedAtMs'].includes(field)));
          if (!verifyPreacceptReceipt({ proof, expected, deviceKey: localDeviceKey,
            nowMs: currentMs, eventKind: event.proof.kind })) throw new Error('Unverified local receipt signature');
          return paddedReceipt(proof);
        } });
      if (!Buffer.isBuffer(sealed) || sealed.length < 2 || sealed.length > maxCiphertextBytes || !proof) {
        throw new Error('Invalid preaccept receipt ciphertext');
      }
      const packet = { recipientId: scope.peerProfileId, recipientDeviceId: scope.peerDeviceId,
        requestId: eventId, envelopeId: receiptId, expiresAtMs,
        ciphertext: sealed.toString('base64url') };
      const record = Buffer.from(JSON.stringify({ version: 1, eventDigest, eventId, kind,
        packetDigest: digest(sealed), packet, proof }));
      try { await tx.insertState(receivedNamespace, key, record); }
      finally { record.fill(0); }
      await tx.putState(receivedIndexNamespace, receivedIndexKey(scope),
        Buffer.from(JSON.stringify({ version: 1, events: [...index, eventId] })));
      if (!requireCurrent() || now() >= expiresAtMs) throw new Error('Preaccept authority expired before commit');
      return { status: 'committed', outcome, packet: { ...packet, ciphertext: Buffer.from(sealed) },
        proof, kind, request: original.request };
    }, () => {
      if (!requireCurrent() || now() >= expiresAtMs) throw new Error('Preaccept authority expired before commit');
    });
    if (!['committed', 'already-committed'].includes(outcome?.status) ||
        outcome.kind !== 'handoff-ack') return outcome;
    if (typeof checkpoint?.finalizeHandoffAck !== 'function' ||
        typeof checkpoint?.observe !== 'function') return { status: 'commit-ambiguous' };
    const after = await storage.transaction(async tx => ({
      record: await readShadowDecisionRecordFromTransaction(tx, {
        localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
        requestId: scope.requestId, requestDigest: outcome.request.requestDigest }),
      receipt: readReceived(await tx.getState(receivedNamespace, key), scope, eventId),
    }));
    const expected = { requesterProfileId: scope.peerProfileId,
      requesterDeviceId: scope.peerDeviceId, recipientProfileId: scope.localProfileId,
      recipientDeviceId: scope.localDeviceId, relayId: scope.relayId,
      generationId: scope.generationId, requestId: scope.requestId,
      eventId, receiptId: outcome.packet.envelopeId,
      requestDigest: outcome.request.requestDigest, eventDigest, expiresAtMs };
    const receiptVerified = Boolean(after.receipt?.kind === 'handoff-ack' &&
      after.receipt.eventDigest === eventDigest &&
      verifyPreacceptReceipt({ proof: after.receipt.proof, expected,
        deviceKey: localDeviceKey, nowMs: now(), eventKind: 'handoff-ack' }));
    if (!receiptVerified) return { status: 'commit-ambiguous' };
    const finalized = await checkpoint.finalizeHandoffAck({ request: outcome.request,
      record: after.record, operationDigest, receiptVerified });
    if (finalized.decision !== 'finalized' &&
        (await checkpoint.observe({ request: outcome.request, record: after.record })).decision !== 'observed') {
      return { status: 'commit-ambiguous' };
    }
    if (!requireCurrent() || now() >= expiresAtMs) return { status: 'unavailable' };
    return outcome;
  } finally { bytes.fill(0); }
}

// Guarded v2 handoff lane. The caller supplies a verified current roster
// callback and the same pinned route lease used by ordinary preaccept receive.
// It is deliberately not mounted by the stock background receiver.
async function commitPreacceptHandoffAckAndReceipt({ storage, scope, eventId, expiresAtMs,
  ciphertext, localRoot, senderRoot, localDeviceKey, verifyRecipientDevice, verifySenderDevice,
  checkpoint,
  openAndSeal, signReceipt, requireCurrent, now = Date.now,
  newId = () => randomBytes(32).toString('hex') }) {
  const key = receiveKey(scope, eventId);
  if (typeof storage?.transaction !== 'function' || typeof openAndSeal !== 'function' ||
      typeof signReceipt !== 'function' || typeof requireCurrent !== 'function' ||
      typeof verifyRecipientDevice !== 'function' || typeof verifySenderDevice !== 'function' ||
      typeof checkpoint?.prepareHandoffAck !== 'function' ||
      typeof checkpoint?.finalizeHandoffAck !== 'function' || !tick(expiresAtMs) ||
      !Buffer.isBuffer(ciphertext) || ciphertext.length < 2 ||
      ciphertext.length > maxCiphertextBytes ||
      friendsProfileIdForRoot(localRoot) !== scope.localProfileId ||
      friendsProfileIdForRoot(senderRoot) !== scope.peerProfileId ||
      deviceIdForKey(localDeviceKey) !== scope.localDeviceId) {
    throw new Error('Invalid v2 preaccept handoff input');
  }
  const bytes = Buffer.from(ciphertext);
  const eventDigest = digest(bytes);
  const operationDigest = digest(Buffer.from(JSON.stringify([scope, eventId, eventDigest, expiresAtMs])));
  const decisionScope = { localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
    requestId: scope.requestId };
  try {
    if (!requireCurrent() || !tick(now()) || now() >= expiresAtMs) return { status: 'unavailable' };
    const before = await storage.transaction(async tx => {
      const proof = await readFriendsRelationshipRequestFromTransaction(tx, {
        localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
        requestId: scope.requestId });
      const verified = await verifyVersionedRequest({ proof,
        expectedSenderProfileId: scope.peerProfileId,
        expectedRecipientProfileId: scope.localProfileId,
        pinnedSenderRoot: senderRoot, nowMs: now(),
        verifyRecipientDevice, verifySenderDevice });
      if (verified.status !== 'verified' || verified.request.version !== 2) return null;
      const snapshot = await new FriendsPairStore({ storage, localProfileId: scope.localProfileId })
        .readPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId);
      const row = snapshot?.pair.requests.find(item => item.requestId === scope.requestId &&
        item.requestDigest === verified.request.requestDigest && item.status === 'pending');
      if (!snapshot || snapshot.peerRoot !== senderRoot || snapshot.pair.blocked || !row) return null;
      const record = await readShadowDecisionRecordFromTransaction(tx, {
        ...decisionScope, requestDigest: verified.request.requestDigest });
      if (!record) return null;
      const existing = readReceived(await tx.getState(receivedNamespace, key), scope, eventId);
      const index = readIndex(await tx.getState(receivedIndexNamespace, receivedIndexKey(scope)));
      return { request: verified.request, record,
        recordDigest: digest(Buffer.from(JSON.stringify(record))), existing, index };
    });
    if (!before) return { status: 'deferred' };
    if (before.existing) {
      const expected = { requesterProfileId: scope.peerProfileId,
        requesterDeviceId: scope.peerDeviceId, recipientProfileId: scope.localProfileId,
        recipientDeviceId: scope.localDeviceId, relayId: scope.relayId,
        generationId: scope.generationId, requestId: scope.requestId,
        eventId, receiptId: before.existing.packet.envelopeId,
        requestDigest: before.request.requestDigest, eventDigest, expiresAtMs };
      const receiptVerified = before.index.includes(eventId) &&
        before.existing.kind === 'handoff-ack' &&
        before.existing.eventDigest === eventDigest &&
        before.existing.packet.expiresAtMs === expiresAtMs &&
        verifyPreacceptReceipt({ proof: before.existing.proof, expected,
          deviceKey: localDeviceKey, nowMs: now(), eventKind: 'handoff-ack' });
      if (!receiptVerified) return { status: 'conflict' };
      const recovered = await checkpoint.finalizeHandoffAck({ request: before.request,
        record: before.record, operationDigest, receiptVerified: true });
      if (recovered.decision !== 'finalized') {
        const observed = await checkpoint.observe({ request: before.request, record: before.record });
        if (observed.decision !== 'observed') return { status: 'commit-ambiguous' };
      }
      if (!requireCurrent() || now() >= expiresAtMs) return { status: 'unavailable' };
      return { status: 'already-committed', packet: before.existing.packet,
        proof: before.existing.proof };
    }
    const prepared = await checkpoint.prepareHandoffAck({ request: before.request,
      record: before.record, operationDigest });
    if (prepared.decision !== 'prepared') return { status: 'commit-ambiguous' };
    const result = await storage.transaction(async tx => {
      const observedAtMs = now();
      if (!tick(observedAtMs) || observedAtMs >= expiresAtMs || !requireCurrent()) {
        return { status: 'unavailable' };
      }
      const requestProof = await readFriendsRelationshipRequestFromTransaction(tx, {
        localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
        requestId: scope.requestId });
      const snapshot = await new FriendsPairStore({ storage, localProfileId: scope.localProfileId })
        .readPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId);
      if (requestProof?.version !== 2 || !snapshot || snapshot.peerRoot !== senderRoot ||
          snapshot.pair.blocked) return { status: 'deferred' };
      const original = await verifyVersionedRequest({ proof: requestProof,
        expectedSenderProfileId: scope.peerProfileId,
        expectedRecipientProfileId: scope.localProfileId,
        pinnedSenderRoot: senderRoot, nowMs: observedAtMs,
        verifyRecipientDevice, verifySenderDevice });
      const request = original.request;
      const row = snapshot.pair.requests.find(item => item.requestId === scope.requestId &&
        item.requestDigest === request?.requestDigest && item.decisionFloor === 'decision-epoch-v2' &&
        item.senderProfileId === scope.peerProfileId && item.recipientProfileId === scope.localProfileId);
      if (original.status !== 'verified' || !row || row.status !== 'pending' ||
          request.expiresAtMs !== expiresAtMs) return { status: 'deferred' };
      const currentDecision = await readShadowDecisionRecordFromTransaction(tx, {
        ...decisionScope, requestDigest: request.requestDigest });
      if (!currentDecision || before.recordDigest !== digest(Buffer.from(JSON.stringify(currentDecision)))) {
        return { status: 'commit-ambiguous' };
      }
      const index = readIndex(await tx.getState(receivedIndexNamespace, receivedIndexKey(scope)));
      const existing = readReceived(await tx.getState(receivedNamespace, key), scope, eventId);
      if (existing) {
        if (!index.includes(eventId) || existing.kind !== 'handoff-ack' ||
            existing.eventDigest !== eventDigest || existing.packet.expiresAtMs !== expiresAtMs) {
          return { status: 'conflict' };
        }
        const expected = { requesterProfileId: scope.peerProfileId,
          requesterDeviceId: scope.peerDeviceId, recipientProfileId: scope.localProfileId,
          recipientDeviceId: scope.localDeviceId, relayId: scope.relayId,
          generationId: scope.generationId, requestId: scope.requestId,
          eventId, receiptId: existing.packet.envelopeId,
          requestDigest: request.requestDigest, eventDigest, expiresAtMs };
        if (!verifyPreacceptReceipt({ proof: existing.proof, expected, deviceKey: localDeviceKey,
          nowMs: observedAtMs, eventKind: 'handoff-ack' })) {
          throw new Error('Invalid protected v2 handoff receipt');
        }
        return { status: 'already-committed', packet: existing.packet, proof: existing.proof };
      }
      if (index.includes(eventId)) throw new Error('Incomplete protected preaccept receive index');
      if (index.length >= 8) return { status: 'capacity' };
      const receiptId = newId();
      if (!hex(receiptId) || receiptId === eventId) throw new Error('Invalid v2 handoff receipt ID');
      let proof;
      const sealed = await openAndSeal({ tx, scope, eventId, receiptId, ciphertext: bytes,
        plaintext: async opened => {
          const event = decodePaddedEvent(opened, scope, eventId);
          const currentMs = now();
          if (!event || event.proof?.kind !== 'handoff-ack' || !tick(currentMs) ||
              currentMs < observedAtMs || currentMs >= expiresAtMs || !requireCurrent()) {
            throw new Error('Invalid v2 handoff event');
          }
          const applied = await applyShadowRequesterDecisionAckFromTransaction(tx, {
            scope: { localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
              requestId: scope.requestId, requestDigest: request.requestDigest },
            request, proof: event.proof, nowMs: currentMs });
          if (!['recorded', 'already-recorded'].includes(applied.status)) {
            throw new Error('V2 handoff ACK rejected: ' + applied.status);
          }
          const value = { version: 1, requesterProfileId: scope.peerProfileId,
            requesterDeviceId: scope.peerDeviceId, recipientProfileId: scope.localProfileId,
            recipientDeviceId: scope.localDeviceId, relayId: scope.relayId,
            generationId: scope.generationId, requestId: scope.requestId,
            eventId, receiptId, requestDigest: request.requestDigest,
            eventDigest, outcome: 'acknowledged', issuedAtMs: currentMs, expiresAtMs };
          const prepared = preparePreacceptReceipt(value);
          if (!prepared) throw new Error('Invalid v2 handoff receipt');
          proof = { ...value, signature: await signReceipt(prepared.frame) };
          const expected = Object.fromEntries(Object.entries(value).filter(([field]) =>
            !['version', 'outcome', 'issuedAtMs'].includes(field)));
          if (!verifyPreacceptReceipt({ proof, expected, deviceKey: localDeviceKey,
            nowMs: currentMs, eventKind: 'handoff-ack' })) throw new Error('Unverified v2 handoff receipt');
          return paddedReceipt(proof);
        } });
      if (!Buffer.isBuffer(sealed) || sealed.length < 2 || sealed.length > maxCiphertextBytes || !proof) {
        throw new Error('Invalid v2 handoff receipt ciphertext');
      }
      const packet = { recipientId: scope.peerProfileId, recipientDeviceId: scope.peerDeviceId,
        requestId: eventId, envelopeId: receiptId, expiresAtMs,
        ciphertext: sealed.toString('base64url') };
      const record = Buffer.from(JSON.stringify({ version: 1, eventDigest, eventId,
        kind: 'handoff-ack', packetDigest: digest(sealed), packet, proof }));
      try { await tx.insertState(receivedNamespace, key, record); }
      finally { record.fill(0); }
      await tx.putState(receivedIndexNamespace, receivedIndexKey(scope),
        Buffer.from(JSON.stringify({ version: 1, events: [...index, eventId] })));
      if (!requireCurrent() || now() >= expiresAtMs) throw new Error('V2 handoff authority expired');
      return { status: 'committed', outcome: 'acknowledged',
        packet: { ...packet, ciphertext: Buffer.from(sealed) }, proof };
    }, () => {
      if (!requireCurrent() || now() >= expiresAtMs) throw new Error('V2 handoff authority expired before commit');
    });
    if (result.status !== 'committed') return { status: 'commit-ambiguous' };
    const after = await storage.transaction(async tx => ({
      record: await readShadowDecisionRecordFromTransaction(tx, {
        ...decisionScope, requestDigest: before.request.requestDigest }),
      receipt: readReceived(await tx.getState(receivedNamespace, key), scope, eventId),
    }));
    const verifiedReceipt = after.record && after.receipt?.kind === 'handoff-ack' &&
      after.receipt.eventDigest === eventDigest && after.receipt.proof?.signature === result.proof.signature;
    const finalized = await checkpoint.finalizeHandoffAck({ request: before.request,
      record: after.record, operationDigest, receiptVerified: verifiedReceipt });
    if (finalized.decision !== 'finalized') return { status: 'commit-ambiguous' };
    if (!requireCurrent() || now() >= expiresAtMs) return { status: 'unavailable' };
    return result;
  } finally { bytes.fill(0); }
}

module.exports = { createPreacceptSignalReceiver, commitPreacceptEventAndReceipt,
  commitPreacceptHandoffAckAndReceipt,
  readPreacceptDeadlineFromTransaction, readCommittedPreacceptReceiptFromTransaction,
  readCommittedPreacceptEventFromTransaction, saveEarlyPreacceptEventFromTransaction,
  saveEarlyPreacceptDeadlineFromTransaction,
  decodePaddedEvent, plaintextBytes, maxCiphertextBytes };
