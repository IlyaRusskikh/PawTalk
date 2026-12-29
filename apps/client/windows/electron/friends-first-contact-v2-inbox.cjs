'use strict';

// Disabled transport prototype. The Relay's transport ACK is never an
// application receipt. Only the exact protected writer may settle this pair.
const { createHash, randomBytes } = require('node:crypto');
const { readPacket } = require('./friends-first-contact-inbox.cjs');
const { rememberReceivedFriendWithdrawalFromTransaction } = require('./friends-request-withdraw-pending.cjs');
const { verifyPrivateFriendRequest } = require('./friends-request-proof.cjs');
const { verifyVersionedRequest } = require('./friends-request-versioned.cjs');
const { verifyPreacceptWithdrawalV2 } = require('./friends-preaccept-withdraw-v2.cjs');
const { decodePaddedEvent, saveEarlyPreacceptEventFromTransaction,
  saveEarlyPreacceptDeadlineFromTransaction } = require('./friends-preaccept-receive.cjs');
const { verifyDeadlineRevision } = require('./friends-preaccept-deadline-prototype.cjs');
const { preparePreacceptReceipt, verifyPreacceptReceipt } = require('./friends-preaccept-receipt.cjs');
const { readFriendsRelationshipRequestFromTransaction } = require('./friends-relationship-proof.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');

const stagedNamespace = 'friends-first-contact-v2-stage';
const receiptNamespace = 'friends-first-contact-v2-receipt';
const tombstoneV2Namespace = 'friends-preaccept-v2-tomb-v1';
const tombstoneV2IndexNamespace = 'friends-preaccept-v2-index-v1';
const maximumV2Tombstones = 32;
const indexNamespace = 'friends-first-contact-v2-index';
const maximumStagedSenders = 8;
const maximumCiphertextBytes = 40 * 1024;
const maximumPlaintextBytes = 2048;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const withdrawalFields = ['version', 'kind', 'requestProof', 'withdrawalProof'];
const requestFields = ['requestId', 'senderProfileId', 'senderRoot', 'recipientProfileId', 'issuedAtMs', 'expiresAtMs', 'signature'];
const proofFields = ['kind', 'actorProfileId', 'actorRoot', 'requestId', 'requestDigest', 'issuedAtMs', 'signature'];
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function scope(input) {
  const { localProfileId, localDeviceId, senderProfileId, senderDeviceId } = input;
  if (![localProfileId, localDeviceId, senderProfileId, senderDeviceId].every(id) ||
      localProfileId === senderProfileId) throw new TypeError('Invalid opaque first-contact scope');
  return [localProfileId, localDeviceId, senderProfileId, senderDeviceId].join('.');
}
function indexKey(input) { return input.localProfileId + '.' + input.localDeviceId; }
function stagedKey(input) { return [input.localProfileId, input.localDeviceId, input.senderProfileId].join('.'); }
function digest(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
function readCanonical(raw, expected, limit) {
  if (!Buffer.isBuffer(raw) || raw.length < 1 || raw.length > limit) throw new Error('Invalid protected opaque event');
  let encoded;
  try {
    const value = JSON.parse(utf8.decode(raw));
    if (!exact(value, expected)) throw new Error('Invalid protected opaque event');
    encoded = Buffer.from(JSON.stringify(value));
    if (!raw.equals(encoded)) throw new Error('Invalid protected opaque event');
    return value;
  } catch { throw new Error('Invalid protected opaque event'); }
  finally { encoded?.fill(0); raw.fill(0); }
}
function readStage(raw) {
  if (raw === null) return null;
  if (!Buffer.isBuffer(raw) || raw.length > 2 * maximumCiphertextBytes) {
    throw new Error('Invalid protected opaque stage');
  }
  let hasRequestId;
  try { hasRequestId = Object.hasOwn(JSON.parse(utf8.decode(raw)), 'requestId'); }
  catch { throw new Error('Invalid protected opaque stage'); }
  const value = readCanonical(raw, ['version', 'senderProfileId', 'senderDeviceId', 'eventId',
    ...(hasRequestId ? ['requestId'] : []),
    'expiresAtMs', 'observedAtMs', 'digest', 'ciphertext'],
    2 * maximumCiphertextBytes);
  if (value.version !== 1 || ![value.senderProfileId, value.senderDeviceId, value.eventId, value.digest].every(id) ||
      (value.requestId !== undefined && !id(value.requestId)) ||
      !time(value.expiresAtMs) ||
      !time(value.observedAtMs) || value.observedAtMs >= value.expiresAtMs ||
      typeof value.ciphertext !== 'string') throw new Error('Invalid protected opaque stage');
  const ciphertext = Buffer.from(value.ciphertext, 'base64url');
  if (ciphertext.length < 2 || ciphertext.length > maximumCiphertextBytes ||
      ciphertext.toString('base64url') !== value.ciphertext || digest(ciphertext) !== value.digest) {
    ciphertext.fill(0);
    throw new Error('Invalid protected opaque stage');
  }
  return { ...value, ciphertext };
}
function readIndex(raw) {
  if (raw === null) return { version: 1, entries: [] };
  const value = readCanonical(raw, ['version', 'entries'], 2048);
  if (value.version !== 1 || !Array.isArray(value.entries) || value.entries.length > maximumStagedSenders ||
      value.entries.some(entry => !id(entry) || value.entries.indexOf(entry) !== value.entries.lastIndexOf(entry)) ||
      value.entries.some((entry, n) => n && value.entries[n - 1] >= entry)) throw new Error('Invalid opaque stage index');
  return value;
}
async function writeIndex(tx, input, entries) {
  if (!entries.length) return tx.removeState(indexNamespace, indexKey(input));
  const raw = Buffer.from(JSON.stringify({ version: 1, entries: [...entries].sort() }));
  try { await tx.putState(indexNamespace, indexKey(input), raw); }
  finally { raw.fill(0); }
}
async function pruneStages(tx, input, nowMs) {
  const index = readIndex(await tx.getState(indexNamespace, indexKey(input)));
  const live = [];
  for (const senderProfileId of index.entries) {
    const key = [input.localProfileId, input.localDeviceId, senderProfileId].join('.');
    const stage = readStage(await tx.getState(stagedNamespace, key));
    if (!stage || stage.senderProfileId !== senderProfileId) throw new Error('Invalid opaque stage index');
    try {
      if (nowMs < stage.observedAtMs) throw new Error('Opaque stage clock rollback');
      if (nowMs >= stage.expiresAtMs) await tx.removeState(stagedNamespace, key);
      else live.push(senderProfileId);
    } finally { stage.ciphertext.fill(0); }
  }
  if (live.length !== index.entries.length) await writeIndex(tx, input, live);
  return live;
}
function readWithdrawal(plaintext) {
  if (!Buffer.isBuffer(plaintext) || plaintext.length < 1 || plaintext.length > maximumPlaintextBytes) return null;
  try {
    const packet = JSON.parse(utf8.decode(plaintext));
    if (!exact(packet, withdrawalFields) || packet.version !== 2 || packet.kind !== 'friend-withdraw' ||
        !exact(packet.requestProof, requestFields) || !exact(packet.withdrawalProof, proofFields)) return null;
    const canonical = Buffer.from(JSON.stringify({ version: 2, kind: 'friend-withdraw',
      requestProof: Object.fromEntries(requestFields.map(field => [field, packet.requestProof[field]])),
      withdrawalProof: Object.fromEntries(proofFields.map(field => [field, packet.withdrawalProof[field]])) }));
    try { return plaintext.equals(canonical) ? packet : null; }
    finally { canonical.fill(0); }
  } catch { return null; }
}
function receiptKey(input, eventId) { return scope(input) + '.' + eventId; }
function tombstoneV2Key(input, requestId) {
  return digest(Buffer.from(JSON.stringify([input.localProfileId, input.localDeviceId,
    input.senderProfileId, input.senderDeviceId, requestId])));
}
function tombstoneV2IndexKey(input) {
  return digest(Buffer.from(JSON.stringify([input.localProfileId, input.localDeviceId,
    input.senderProfileId, input.senderDeviceId])));
}
function readV2TombstoneIndex(raw) {
  if (raw === null) return [];
  const value = readCanonical(raw, ['version', 'entries'], 4096);
  if (value.version !== 1 || !Array.isArray(value.entries) ||
      value.entries.length > maximumV2Tombstones ||
      value.entries.some((entry, n) => !exact(entry, ['requestId', 'expiresAtMs']) ||
        !id(entry.requestId) || !time(entry.expiresAtMs) ||
        (n > 0 && value.entries[n - 1].requestId >= entry.requestId))) {
    throw new Error('Invalid protected v2 withdrawal index');
  }
  return value.entries;
}
async function insertV2Tombstone(tx, input, requestProof, eventDigest, observedAtMs) {
  const indexKey = tombstoneV2IndexKey(input);
  const current = readV2TombstoneIndex(await tx.getState(tombstoneV2IndexNamespace, indexKey));
  const live = [];
  for (const entry of current) {
    if (entry.expiresAtMs <= observedAtMs) {
      await tx.removeState(tombstoneV2Namespace, tombstoneV2Key(input, entry.requestId));
    } else live.push(entry);
  }
  if (live.length >= maximumV2Tombstones ||
      live.some(entry => entry.requestId === requestProof.requestId)) {
    throw new Error('Protected v2 withdrawal capacity exceeded');
  }
  const record = Buffer.from(JSON.stringify({ version: 1,
    requestDigest: digest(Buffer.from(JSON.stringify(requestProof))),
    eventDigest, observedAtMs, expiresAtMs: requestProof.expiresAtMs }));
  try { await tx.insertState(tombstoneV2Namespace,
    tombstoneV2Key(input, requestProof.requestId), record); }
  finally { record.fill(0); }
  const entries = [...live, { requestId: requestProof.requestId,
    expiresAtMs: requestProof.expiresAtMs }].sort((a, b) => a.requestId.localeCompare(b.requestId));
  const encoded = Buffer.from(JSON.stringify({ version: 1, entries }));
  try { await tx.putState(tombstoneV2IndexNamespace, indexKey, encoded); }
  finally { encoded.fill(0); }
}
async function readV2TombstoneFromTransaction(tx, input, requestProof, nowMs) {
  if (requestProof?.version !== 2 || !id(requestProof.requestId)) return false;
  const index = readV2TombstoneIndex(await tx.getState(tombstoneV2IndexNamespace,
    tombstoneV2IndexKey(input)));
  const listed = index.some(entry => entry.requestId === requestProof.requestId &&
    entry.expiresAtMs === requestProof.expiresAtMs);
  const raw = await tx.getState(tombstoneV2Namespace, tombstoneV2Key(input, requestProof.requestId));
  if (raw === null) {
    if (listed) throw new Error('Incomplete protected v2 withdrawal index');
    return false;
  }
  if (!listed) throw new Error('Unindexed protected v2 withdrawal');
  const value = readCanonical(raw, ['version', 'requestDigest', 'eventDigest',
    'observedAtMs', 'expiresAtMs'], 256);
  if (value.version !== 1 || !id(value.requestDigest) || !id(value.eventDigest) ||
      !time(value.observedAtMs) || !time(value.expiresAtMs) ||
      nowMs < value.observedAtMs || value.requestDigest !== digest(Buffer.from(JSON.stringify(requestProof))) ||
      value.expiresAtMs !== requestProof.expiresAtMs) throw new Error('Invalid protected v2 withdrawal tombstone');
  return nowMs < value.expiresAtMs;
}
function readReceipt(raw) {
  if (raw === null) return null;
  const value = readCanonical(raw, ['version', 'digest'], 96);
  if (value.version !== 1 || !id(value.digest)) throw new Error('Invalid opaque receipt');
  return value.digest;
}
function readOriginalReceipt(raw, input) {
  if (raw === null) return false;
  const value = readCanonical(raw, ['version', 'localDeviceId', 'senderDeviceId', 'digest'], 384);
  if (value.version !== 1 || value.localDeviceId !== input.localDeviceId ||
      value.senderDeviceId !== input.senderDeviceId || !id(value.digest)) {
    throw new Error('Invalid original request receipt');
  }
  return true;
}
function valid(input) {
  scope(input);
  if (friendsProfileIdForRoot(input.localRoot) !== input.localProfileId ||
      friendsProfileIdForRoot(input.senderRoot) !== input.senderProfileId ||
      !id(input.eventId) || !time(input.expiresAtMs) || typeof input.requireCurrent !== 'function' ||
      typeof input.now !== 'function') throw new TypeError('Invalid opaque first-contact authority');
}
function validStage(input) {
  scope(input);
  if (!id(input.eventId) || (input.requestId !== undefined && !id(input.requestId)) ||
      !time(input.expiresAtMs) || typeof input.requireCurrent !== 'function' ||
      typeof input.now !== 'function') throw new TypeError('Invalid opaque first-contact stage');
}
function requireLive(input, prior = 0) {
  const nowMs = input.now();
  if (!time(nowMs) || nowMs < prior || nowMs >= input.expiresAtMs || input.requireCurrent() !== true) {
    throw new Error('Opaque first-contact authority expired');
  }
  return nowMs;
}

// One unopened Signal packet per sender profile, at most eight senders per local device.
// Libsignal may emit a second PreKey until the initiator receives a reply. A conflicting event is
// deferred, never dropped or acknowledged. The pinned inbox sweep supplies
// these exact unopened bytes; application receipts are a separate step.
async function stageOpaqueWithdrawal({ storage, ciphertext, ...input }) {
  validStage(input);
  if (!Buffer.isBuffer(ciphertext) || ciphertext.length < 2 || ciphertext.length > maximumCiphertextBytes) {
    return { status: 'invalid-event' };
  }
  const bytes = Buffer.from(ciphertext);
  const eventDigest = digest(bytes);
  const key = stagedKey(input);
  try {
    return await storage.transaction(async tx => {
      const observedAtMs = requireLive(input);
      const settled = readReceipt(await tx.getState(receiptNamespace, receiptKey(input, input.eventId)));
      if (settled) return { status: settled === eventDigest ? 'duplicate' : 'event-conflict' };
      const live = await pruneStages(tx, input, observedAtMs);
      const prior = readStage(await tx.getState(stagedNamespace, key));
      try {
        if (prior && !live.includes(input.senderProfileId)) throw new Error('Invalid opaque stage index');
        if (prior && observedAtMs < prior.observedAtMs) return { status: 'clock-rollback' };
        if (prior && observedAtMs < prior.expiresAtMs) return { status: prior.senderProfileId === input.senderProfileId &&
          prior.senderDeviceId === input.senderDeviceId && prior.eventId === input.eventId &&
          prior.requestId === input.requestId && prior.digest === eventDigest ?
          'staged' : 'capacity' };
        if (!prior && live.length >= maximumStagedSenders) return { status: 'capacity' };
        if (prior) await tx.removeState(stagedNamespace, key);
        const record = Buffer.from(JSON.stringify({ version: 1, senderProfileId: input.senderProfileId,
          senderDeviceId: input.senderDeviceId, eventId: input.eventId,
          ...(input.requestId && { requestId: input.requestId }),
          expiresAtMs: input.expiresAtMs, observedAtMs, digest: eventDigest, ciphertext: bytes.toString('base64url') }));
        try { await tx.insertState(stagedNamespace, key, record); }
        finally { record.fill(0); }
        if (!prior) await writeIndex(tx, input, [...live, input.senderProfileId]);
        requireLive(input, observedAtMs);
        return { status: 'staged' };
      } finally { prior?.ciphertext.fill(0); }
    }, () => requireLive(input) > 0);
  } finally { bytes.fill(0); }
}

// Paired v2 path for an opaque event that reached this device before its
// original PreKey request. The caller has already decrypted and authenticated
// that request inside this same protected transaction. Its eventual request
// row (for shorten) and this receipt commit or roll back together.
async function commitStagedGenericPreacceptFromTransaction({ tx, packet, input,
  openPacket, sealReceipt, signReceipt, localDeviceKey, verifySenderDevice,
  verifyRecipientDevice, nowMs, requireCurrent,
  newId = () => randomBytes(32).toString('hex') }) {
  valid(input);
  if (!tx || !packet || packet.proof?.version !== 2 || !id(input.requestId) ||
      ![openPacket, sealReceipt, signReceipt, verifySenderDevice,
        verifyRecipientDevice, requireCurrent].every(fn => typeof fn === 'function') ||
      typeof localDeviceKey !== 'string' || !time(nowMs) || !requireCurrent()) {
    throw new Error('Invalid paired preaccept authority');
  }
  const stage = readStage(await tx.getState(stagedNamespace, stagedKey(input)));
  if (!stage) return null;
  let opened;
  let plaintext;
  try {
    if (stage.requestId !== input.requestId || stage.senderProfileId !== input.senderProfileId ||
        stage.senderDeviceId !== input.senderDeviceId || nowMs < stage.observedAtMs ||
        stage.expiresAtMs !== packet.proof.expiresAtMs || nowMs >= stage.expiresAtMs) {
      throw new Error('Staged preaccept event does not match the request');
    }
    const original = await verifyVersionedRequest({ proof: packet.proof,
      expectedSenderProfileId: input.senderProfileId,
      expectedRecipientProfileId: input.localProfileId,
      pinnedSenderRoot: input.senderRoot, nowMs,
      verifySenderDevice, verifyRecipientDevice });
    if (original.status !== 'verified' || original.request.requestId !== input.requestId ||
        original.request.senderDeviceId !== input.senderDeviceId ||
        original.request.recipientDeviceId !== input.localDeviceId) {
      throw new Error('Invalid paired v2 request proof');
    }
    const scope = { localProfileId: input.localProfileId, localDeviceId: input.localDeviceId,
      peerProfileId: input.senderProfileId, peerDeviceId: input.senderDeviceId,
      relayId: input.relayId, generationId: input.generationId, requestId: input.requestId };
    opened = await openPacket({ tx, address: { senderProfileId: input.senderProfileId,
      senderDeviceId: input.senderDeviceId, recipientProfileId: input.localProfileId,
      recipientDeviceId: input.localDeviceId, envelopeId: stage.eventId }, ciphertext: stage.ciphertext });
    const event = decodePaddedEvent(opened, scope, stage.eventId);
    if (!event) throw new Error('Invalid staged preaccept plaintext');
    const pair = await new FriendsPairStore({ storage: input.storage,
      localProfileId: input.localProfileId }).readPairFromTransaction(tx,
      input.localProfileId, input.senderProfileId);
    if (pair?.pair.blocked || pair?.pair.friendSinceMs != null ||
        pair?.pair.requests.some(row => row.status === 'pending' ||
          row.requestId === input.requestId)) {
      throw new Error('Paired preaccept conflicts with relationship state');
    }
    let decision;
    let outcome;
    if (event.proof?.version === 2 && event.proof.kind === 'withdraw') {
      const verified = await verifyPreacceptWithdrawalV2({ request: original.request,
        proof: event.proof, pinnedSenderRoot: input.senderRoot, nowMs, verifySenderDevice });
      if (verified.status !== 'verified') throw new Error('Invalid paired v2 withdrawal');
      await insertV2Tombstone(tx, input, packet.proof, stage.digest, nowMs);
      decision = 'withdrawn';
      outcome = 'closed';
    } else {
      const verified = verifyDeadlineRevision({ request: original.request,
        proof: event.proof, pinnedSenderRoot: input.senderRoot, nowMs });
      if (!verified) throw new Error('Invalid paired deadline proof');
      const deadline = await saveEarlyPreacceptDeadlineFromTransaction(tx, scope, original.request, verified, nowMs);
      decision = deadline.expired ? 'expired' : 'shortened';
      outcome = 'shortened';
    }
    const receiptId = newId();
    if (!id(receiptId) || receiptId === stage.eventId) throw new Error('Invalid paired receipt ID');
    const value = { version: 1, requesterProfileId: input.senderProfileId,
      requesterDeviceId: input.senderDeviceId, recipientProfileId: input.localProfileId,
      recipientDeviceId: input.localDeviceId, relayId: input.relayId,
      generationId: input.generationId, requestId: input.requestId,
      eventId: stage.eventId, receiptId,
      requestDigest: original.request.requestDigest, eventDigest: stage.digest,
      outcome, issuedAtMs: nowMs, expiresAtMs: stage.expiresAtMs };
    const prepared = preparePreacceptReceipt(value);
    if (!prepared) throw new Error('Invalid paired receipt');
    const proof = { ...value, signature: await signReceipt(prepared.frame) };
    const expected = Object.fromEntries(Object.entries(value).filter(([field]) =>
      !['version', 'outcome', 'issuedAtMs'].includes(field)));
    if (!verifyPreacceptReceipt({ proof, expected, deviceKey: localDeviceKey,
      nowMs, eventKind: event.proof.kind })) throw new Error('Unverified paired receipt');
    const raw = Buffer.from(JSON.stringify({ version: 1, type: 'preaccept-receipt', proof }));
    try {
      if (raw.length > 2048) throw new Error('Paired receipt exceeds fixed plaintext');
      plaintext = Buffer.alloc(2048, 0x20);
      raw.copy(plaintext);
    } finally { raw.fill(0); }
    const ciphertext = await sealReceipt({ tx, address: {
      senderProfileId: input.localProfileId, senderDeviceId: input.localDeviceId,
      recipientProfileId: input.senderProfileId, recipientDeviceId: input.senderDeviceId,
      envelopeId: receiptId }, plaintext });
    if (!Buffer.isBuffer(ciphertext) || ciphertext.length < 2 || ciphertext.length > 3072) {
      throw new Error('Invalid paired receipt ciphertext');
    }
    const transport = { recipientId: input.senderProfileId,
      recipientDeviceId: input.senderDeviceId, requestId: stage.eventId,
      envelopeId: receiptId, expiresAtMs: stage.expiresAtMs, ciphertext };
    await saveEarlyPreacceptEventFromTransaction(tx, { scope, eventId: stage.eventId,
      eventDigest: stage.digest, kind: event.proof.kind, packet: transport,
      proof, localDeviceKey, nowMs });
    const receipt = Buffer.from(JSON.stringify({ version: 1, digest: stage.digest }));
    try { await tx.insertState(receiptNamespace, receiptKey(input, stage.eventId), receipt); }
    finally { receipt.fill(0); }
    await tx.removeState(stagedNamespace, stagedKey(input));
    const index = readIndex(await tx.getState(indexNamespace, indexKey(input)));
    if (!index.entries.includes(input.senderProfileId)) throw new Error('Invalid paired stage index');
    await writeIndex(tx, input, index.entries.filter(sender => sender !== input.senderProfileId));
    if (!requireCurrent()) throw new Error('Paired preaccept authority changed');
    return { decision, packet: { ...transport, ciphertext: Buffer.from(ciphertext) } };
  } finally { stage.ciphertext.fill(0); opened?.fill(0); plaintext?.fill(0); }
}

// Caller must have verified the exact current sender roster and pinned local
// receive authority. openPacket must be a qualified libsignal binding using tx.
// Its two decryptions, consumed prekeys, tombstone, receipts and stage removal
// commit together; any failure rolls all of them back.
async function commitOpaqueWithdrawalPair({ storage, requestCiphertext, requestEventId, openPacket, ...input }) {
  valid(input);
  if (!id(requestEventId) || requestEventId === input.eventId ||
      !Buffer.isBuffer(requestCiphertext) || requestCiphertext.length < 2 ||
      requestCiphertext.length > maximumCiphertextBytes || typeof openPacket !== 'function') {
    return { status: 'invalid-event' };
  }
  const request = Buffer.from(requestCiphertext);
  const requestDigest = digest(request);
  const key = stagedKey(input);
  try {
    return await storage.transaction(async tx => {
      const observedAtMs = requireLive(input);
      const earlier = readReceipt(await tx.getState(receiptNamespace, receiptKey(input, requestEventId)));
      if (earlier) return { status: earlier === requestDigest ? 'duplicate' : 'event-conflict' };
      const stage = readStage(await tx.getState(stagedNamespace, key));
      if (!stage) return { status: 'deferred' };
      try {
        if (stage.senderProfileId !== input.senderProfileId || stage.senderDeviceId !== input.senderDeviceId ||
            (stage.requestId !== undefined && stage.requestId !== requestEventId) ||
            stage.eventId !== input.eventId || stage.expiresAtMs !== input.expiresAtMs ||
            observedAtMs < stage.observedAtMs) return { status: 'event-conflict' };
        const address = eventId => ({ senderProfileId: input.senderProfileId, senderDeviceId: input.senderDeviceId,
          recipientProfileId: input.localProfileId, recipientDeviceId: input.localDeviceId, envelopeId: eventId });
        let opened;
        let withdrawn;
        try {
          opened = await openPacket({ tx, address: address(requestEventId), ciphertext: request });
          const parsed = readPacket(opened);
          // senderCard is parsed only to preserve the existing request shape.
          // It grants no authority here: the caller must pin senderRoot and
          // hold the exact current signed roster through this transaction.
          if (!parsed || parsed.proof.requestId !== requestEventId || parsed.proof.senderRoot !== input.senderRoot ||
              parsed.senderCard.profileRoot !== input.senderRoot) throw new Error('Invalid opaque request proof');
          withdrawn = await openPacket({ tx, address: address(stage.eventId), ciphertext: stage.ciphertext });
          let result;
          if (parsed.proof.version === 2) {
            if (![input.relayId, input.generationId, input.requestId].every(id) ||
                input.requestId !== requestEventId ||
                typeof input.verifySenderDevice !== 'function' ||
                typeof input.verifyRecipientDevice !== 'function') {
              throw new Error('V2 opaque authority unavailable');
            }
            const event = decodePaddedEvent(withdrawn, {
              localProfileId: input.localProfileId, localDeviceId: input.localDeviceId,
              peerProfileId: input.senderProfileId, peerDeviceId: input.senderDeviceId,
              relayId: input.relayId, generationId: input.generationId,
              requestId: requestEventId }, stage.eventId);
            if (!event || event.proof?.version !== 2 || event.proof.kind !== 'withdraw') {
              throw new Error('Invalid opaque v2 withdrawal envelope');
            }
            const original = await verifyVersionedRequest({ proof: parsed.proof,
              expectedSenderProfileId: input.senderProfileId,
              expectedRecipientProfileId: input.localProfileId,
              pinnedSenderRoot: input.senderRoot,
              nowMs: requireLive(input, observedAtMs),
              verifySenderDevice: input.verifySenderDevice,
              verifyRecipientDevice: input.verifyRecipientDevice });
            if (original.status !== 'verified' || original.request.recipientDeviceId !== input.localDeviceId ||
                original.request.senderDeviceId !== input.senderDeviceId) {
              throw new Error('Invalid opaque v2 request proof');
            }
            const checked = await verifyPreacceptWithdrawalV2({ request: original.request,
              proof: event.proof, pinnedSenderRoot: input.senderRoot,
              nowMs: requireLive(input, observedAtMs),
              verifySenderDevice: input.verifySenderDevice });
            if (checked.status !== 'verified') throw new Error('Invalid opaque v2 withdrawal proof');
            const pair = await new FriendsPairStore({
              storage, localProfileId: input.localProfileId }).readPairFromTransaction(tx,
              input.localProfileId, input.senderProfileId);
            if (pair?.pair.blocked || pair?.pair.friendSinceMs != null ||
                pair?.pair.requests.some(row => row.requestId === requestEventId)) {
              throw new Error('Opaque v2 withdrawal conflicts with protected pair');
            }
            await insertV2Tombstone(tx, input, parsed.proof, stage.digest, observedAtMs);
            result = { status: 'tombstoned' };
          } else {
            const control = readWithdrawal(withdrawn);
            if (!control || JSON.stringify(control.requestProof) !== JSON.stringify(parsed.proof)) {
              throw new Error('Invalid opaque withdrawal binding');
            }
            // The legacy packet binds its ID to the exact signed proof.
            if (stage.eventId !== digest(Buffer.from(JSON.stringify(control.withdrawalProof)))) {
              throw new Error('Invalid opaque withdrawal event ID');
            }
            const verified = await verifyPrivateFriendRequest({ proof: parsed.proof,
              expectedSenderProfileId: input.senderProfileId, expectedRecipientProfileId: input.localProfileId,
              pinnedSenderRoot: input.senderRoot, nowMs: requireLive(input, observedAtMs) });
            if (verified.status !== 'verified') throw new Error('Invalid opaque request signature');
            result = await rememberReceivedFriendWithdrawalFromTransaction(tx, { storage,
              localProfileId: input.localProfileId, localRoot: input.localRoot, senderProfileId: input.senderProfileId,
              senderRoot: input.senderRoot, requestProof: parsed.proof, withdrawalProof: control.withdrawalProof,
              nowMs: requireLive(input, observedAtMs), policy: input.policy,
              maximumRequests: input.maximumRequests });
          }
          if (!['tombstoned', 'withdrawn-locally', 'duplicate', 'accepted'].includes(result.status)) {
            throw new Error('Opaque withdrawal rejected: ' + result.status);
          }
          for (const [eventId, eventDigest] of [[requestEventId, requestDigest], [stage.eventId, stage.digest]]) {
            const receipt = Buffer.from(JSON.stringify({ version: 1, digest: eventDigest }));
            try { await tx.insertState(receiptNamespace, receiptKey(input, eventId), receipt); }
            finally { receipt.fill(0); }
          }
          await tx.removeState(stagedNamespace, key);
          const index = readIndex(await tx.getState(indexNamespace, indexKey(input)));
          if (!index.entries.includes(input.senderProfileId)) throw new Error('Invalid opaque stage index');
          await writeIndex(tx, input, index.entries.filter(sender => sender !== input.senderProfileId));
          requireLive(input, observedAtMs);
          return { status: 'committed', decision: result.status };
        } finally { opened?.fill(0); withdrawn?.fill(0); }
      } finally { stage.ciphertext.fill(0); }
    }, () => requireLive(input) > 0);
  } finally { request.fill(0); }
}

// Request-first path: the ordinary request writer has already committed the
// original session advance, visible row, signed proof and exact local receipt.
// This writer consumes only the later withdrawal, in the same protected
// transaction as its tombstone and replay guard.
async function commitOpaqueWithdrawalAfterRequest({ storage, requestEventId, ciphertext, openPacket, ...input }) {
  valid(input);
  if (!id(requestEventId) || requestEventId === input.eventId ||
      !Buffer.isBuffer(ciphertext) || ciphertext.length < 2 || ciphertext.length > maximumCiphertextBytes ||
      typeof openPacket !== 'function') return { status: 'invalid-event' };
  const bytes = Buffer.from(ciphertext);
  const eventDigest = digest(bytes);
  try {
    return await storage.transaction(async tx => {
      const observedAtMs = requireLive(input);
      const earlier = readReceipt(await tx.getState(receiptNamespace, receiptKey(input, input.eventId)));
      if (earlier) return { status: earlier === eventDigest ? 'duplicate' : 'event-conflict' };
      const requestReceiptKey = [input.localProfileId, input.senderProfileId, requestEventId].join('.');
      if (!readOriginalReceipt(await tx.getState('friends-first-contact-inbox', requestReceiptKey), input)) {
        return { status: 'deferred' };
      }
      const requestProof = await readFriendsRelationshipRequestFromTransaction(tx, {
        localProfileId: input.localProfileId, peerProfileId: input.senderProfileId, requestId: requestEventId });
      if (!requestProof || requestProof.senderRoot !== input.senderRoot) throw new Error('Invalid original request proof');
      const verified = await verifyPrivateFriendRequest({ proof: requestProof,
        expectedSenderProfileId: input.senderProfileId, expectedRecipientProfileId: input.localProfileId,
        pinnedSenderRoot: input.senderRoot, nowMs: requireLive(input, observedAtMs) });
      if (verified.status !== 'verified') throw new Error('Invalid original request signature');
      let opened;
      try {
        opened = await openPacket({ tx, address: { senderProfileId: input.senderProfileId,
          senderDeviceId: input.senderDeviceId, recipientProfileId: input.localProfileId,
          recipientDeviceId: input.localDeviceId, envelopeId: input.eventId }, ciphertext: bytes });
        const control = readWithdrawal(opened);
        if (!control || JSON.stringify(control.requestProof) !== JSON.stringify(requestProof) ||
            input.eventId !== digest(Buffer.from(JSON.stringify(control.withdrawalProof)))) {
          throw new Error('Invalid opaque withdrawal binding');
        }
        const result = await rememberReceivedFriendWithdrawalFromTransaction(tx, { storage,
          localProfileId: input.localProfileId, localRoot: input.localRoot, senderProfileId: input.senderProfileId,
          senderRoot: input.senderRoot, requestProof, withdrawalProof: control.withdrawalProof,
          nowMs: requireLive(input, observedAtMs), policy: input.policy, maximumRequests: input.maximumRequests });
        if (!['tombstoned', 'withdrawn-locally', 'duplicate', 'accepted'].includes(result.status)) {
          throw new Error('Opaque withdrawal rejected: ' + result.status);
        }
        const receipt = Buffer.from(JSON.stringify({ version: 1, digest: eventDigest }));
        try { await tx.insertState(receiptNamespace, receiptKey(input, input.eventId), receipt); }
        finally { receipt.fill(0); }
        requireLive(input, observedAtMs);
        return { status: 'committed', decision: result.status };
      } finally { opened?.fill(0); }
    }, () => requireLive(input) > 0);
  } finally { bytes.fill(0); }
}

// Used only by the opt-in v2 request writer. Invalid protected state is never
// treated as an expired event or silently discarded.
module.exports = { stageOpaqueWithdrawal, commitOpaqueWithdrawalPair,
  commitStagedGenericPreacceptFromTransaction,
  commitOpaqueWithdrawalAfterRequest, readV2TombstoneFromTransaction,
  readStage, pruneStages };
