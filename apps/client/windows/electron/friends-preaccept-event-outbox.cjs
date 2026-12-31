'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readFriendsRelationshipRequestFromTransaction } = require('./friends-relationship-proof.cjs');
const { readPendingWithdrawalFromTransaction } = require('./friends-request-withdraw-pending.cjs');
const { verifyPrivateFriendResolution } = require('./friends-request-proof.cjs');
const { verifyVersionedRequest } = require('./friends-request-versioned.cjs');
const { verifyPreacceptWithdrawalV2 } = require('./friends-preaccept-withdraw-v2.cjs');
const { verifyDeadlineRevision } = require('./friends-preaccept-deadline-prototype.cjs');
const { encodeEvent, eventPlaintextBytes } = require('./friends-preaccept-event-frame.cjs');
const { observeFriendDecisionHostChain, matchFriendDecisionHostChain } = require('./friends-decision-host-chain.cjs');

// DMTransactionalState limits namespaces to 32 chars and keys to 400 chars.
// No stock Client has written these gated records under the earlier names.
const namespace = 'friends-preaccept-outbox-v1';
const budgetNamespace = 'friends-preaccept-budget-v1';
const indexNamespace = 'friends-preaccept-index-v1';
const maxRecipients = 16;
const maxEventsPerDevice = 8;
const plaintextBytes = eventPlaintextBytes;
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const tick = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const eventScopeFields = ['localProfileId', 'localDeviceId', 'peerProfileId', 'requestId', 'relayId', 'generationId'];
const requestFields = ['requestId', 'senderProfileId', 'senderRoot', 'recipientProfileId', 'issuedAtMs', 'expiresAtMs', 'signature'];
const withdrawalFields = ['kind', 'actorProfileId', 'actorRoot', 'requestId', 'requestDigest', 'issuedAtMs', 'signature'];
const validBearer = value => typeof value === 'string' && Buffer.from(value, 'base64url').length === 32 &&
  Buffer.from(value, 'base64url').toString('base64url') === value;

function outboxKey(scope, logicalId) {
  if (!exact(scope, eventScopeFields) || !eventScopeFields.every(field => hex(scope[field])) ||
      scope.localProfileId === scope.peerProfileId || !hex(logicalId)) throw new Error('Invalid preaccept event scope');
  return compactKey('outbox', [...eventScopeFields.map(field => scope[field]), logicalId]);
}

function audienceKey(scope, deviceId) {
  return compactKey('budget', [...eventScopeFields.map(field => scope[field]), deviceId]);
}

function compactKey(kind, fields) {
  return createHash('sha256').update('pawtalk-friends-preaccept-event-state-v1\x00')
    .update(kind).update('\x00').update(JSON.stringify(fields)).digest('hex');
}

async function localRemotePending(tx, scope, requestDigest, proofDigest, requestProof = null) {
  const marker = await readPendingWithdrawalFromTransaction(tx, {
    localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId, requestId: scope.requestId,
  });
  return marker?.requestDigest === requestDigest &&
    (requestProof === null || JSON.stringify(marker.requestProof) === JSON.stringify(requestProof)) &&
    createHash('sha256').update(JSON.stringify({ kind: 'withdraw', proof: marker.withdrawalProof })).digest('hex') === proofDigest;
}

function indexKey(scope) { return compactKey('index', eventScopeFields.map(field => scope[field])); }

function canonicalIndex(raw) {
  if (raw === null) return [];
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 10_000) throw new Error();
    const value = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(value) || value.length > 128 || value.some(id => !hex(id)) ||
        new Set(value).size !== value.length || !raw.equals(Buffer.from(JSON.stringify(value)))) throw new Error();
    return value;
  } catch { throw new Error('Invalid protected preaccept event index'); }
  finally { raw.fill(0); }
}

function canonicalRecord(raw) {
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 200_000) throw new Error();
    const record = JSON.parse(raw.toString('utf8'));
    if (!exact(record, ['version', 'scope', 'logicalId', 'kind', 'requestDigest', 'proofDigest', 'expiresAtMs', 'packets']) ||
        record.version !== 1 || !hex(record.logicalId) || !hex(record.requestDigest) ||
        !['shorten', 'withdraw'].includes(record.kind) || !hex(record.proofDigest) || !tick(record.expiresAtMs) ||
        outboxKey(record.scope, record.logicalId) === '' || !Array.isArray(record.packets) ||
        record.packets.length < 1 || record.packets.length > maxRecipients) throw new Error();
    let previous = '';
    for (const packet of record.packets) {
      if (!exact(packet, ['recipientId', 'recipientDeviceId', 'requestId', 'envelopeId', 'opaqueBearer', 'expiresAtMs', 'ciphertext']) ||
          packet.recipientId !== record.scope.peerProfileId || !hex(packet.recipientDeviceId) ||
          packet.recipientDeviceId <= previous || packet.requestId !== record.scope.requestId ||
          !hex(packet.envelopeId) || packet.expiresAtMs !== record.expiresAtMs ||
          !validBearer(packet.opaqueBearer) ||
          typeof packet.ciphertext !== 'string' || !packet.ciphertext.length || packet.ciphertext.length > 4096 ||
          Buffer.from(packet.ciphertext, 'base64url').toString('base64url') !== packet.ciphertext) throw new Error();
      previous = packet.recipientDeviceId;
    }
    if (!raw.equals(Buffer.from(JSON.stringify(record)))) throw new Error();
    return record;
  } catch { throw new Error('Invalid protected preaccept event outbox'); }
  finally { raw.fill(0); }
}

// The peer public key must come from an already verified device identity. A
// first-contact request establishes this ordinary Signal session; this method
// never claims a new prekey or accepts an archived session. Until the peer
// replies, libsignal may continue the same session in PreKey framing.
function createPreacceptSignalSealer({ api, local, peer }) {
  const bind = createDMSignalBinding({ api, local, peer, continueExistingSession: true });
  return async ({ tx, scope, target, envelopeId, plaintext }) => {
    const signal = bind(tx);
    if (!await signal.hasCurrentSession()) throw new Error('Preaccept Signal session is unavailable');
    const ciphertext = await signal.encryptMessage({
      senderProfileId: scope.localProfileId, senderDeviceId: scope.localDeviceId,
      recipientProfileId: scope.peerProfileId, recipientDeviceId: target.deviceId, envelopeId,
    }, plaintext);
    if (!Buffer.isBuffer(ciphertext) || ![api.CiphertextMessageType.PreKey,
      api.CiphertextMessageType.Whisper].includes(ciphertext[0])) {
      throw new Error('Preaccept event requires an active Signal continuation');
    }
    return ciphertext;
  };
}

async function verifiedProof(requestProof, proof, kind, scope, nowMs,
  verifySenderDevice, verifyRecipientDevice) {
  if (requestProof?.version !== 2 && !exact(requestProof, requestFields)) return null;
  const original = await verifyVersionedRequest({ proof: requestProof,
    expectedSenderProfileId: scope.localProfileId, expectedRecipientProfileId: scope.peerProfileId,
    pinnedSenderRoot: requestProof?.senderRoot, nowMs,
    verifySenderDevice, verifyRecipientDevice });
  if (original.status !== 'verified' || original.request.requestId !== scope.requestId ||
      (original.request.version === 2 && original.request.senderDeviceId !== scope.localDeviceId)) return null;
  if (kind === 'withdraw') {
    if (original.request.version === 2) {
      const result = await verifyPreacceptWithdrawalV2({ request: original.request,
        proof, pinnedSenderRoot: requestProof.senderRoot, nowMs, verifySenderDevice });
      return result.status === 'verified' ? original.request : null;
    }
    if (!exact(proof, withdrawalFields)) return null;
    const result = await verifyPrivateFriendResolution({ request: original.request, proof,
      pinnedActorRoot: requestProof.senderRoot, nowMs });
    return result.status === 'verified' && result.event.kind === 'withdraw' ? original.request : null;
  }
  if (kind === 'shorten') {
    return verifyDeadlineRevision({ request: original.request, proof,
      pinnedSenderRoot: requestProof.senderRoot, nowMs }) ? original.request : null;
  }
  return null;
}

// One protected writer commits every Signal ratchet advance, exact bytes and
// per-device quota charge before any HTTPS call. Retry reads the same record.
async function stagePreacceptEvent({ storage, scope, logicalId, kind, proof, requestProof, recipients,
  sealPacket, requireCurrent, verifySenderDevice, verifyRecipientDevice, hostDecision,
  now = Date.now, newId = () => randomBytes(32).toString('hex') }) {
  const key = outboxKey(scope, logicalId);
  if (!Array.isArray(recipients) || recipients.length < 1 || recipients.length > maxRecipients ||
      typeof storage?.transaction !== 'function' || typeof sealPacket !== 'function' ||
      typeof requireCurrent !== 'function' || !['shorten', 'withdraw'].includes(kind)) {
    throw new Error('Invalid preaccept event staging');
  }
  const targets = [...recipients].sort((a, b) => a.deviceId.localeCompare(b.deviceId));
  let previous = '';
  const bearers = new Set();
  for (const target of targets) {
    if (!hex(target?.deviceId) || target.deviceId <= previous ||
        !validBearer(target.opaqueBearer) || bearers.has(target.opaqueBearer)) throw new Error('Invalid preaccept audience');
    previous = target.deviceId;
    bearers.add(target.opaqueBearer);
  }
  const proofDigest = createHash('sha256').update(JSON.stringify({ kind, proof })).digest('hex');
  const at = now();
  const original = tick(at) && await verifiedProof(requestProof, proof, kind, scope, at,
    verifySenderDevice, verifyRecipientDevice);
  if (!original || !requireCurrent()) return { status: 'unavailable' };
  const historicalAudience = async (atMs, pin) => {
    if (original.version !== 2) return true;
    if (!hostDecision) return targets.length === 1 &&
      targets[0].deviceId === original.recipientDeviceId;
    const input = { ...hostDecision, request: original, nowMs: atMs };
    const observed = pin ? await observeFriendDecisionHostChain(input) : matchFriendDecisionHostChain(input);
    return observed?.matched === true && observed.phase === 'active' &&
      observed.historicalHolderDeviceIds.length === targets.length &&
      observed.historicalHolderDeviceIds.every((id, index) => id === targets[index].deviceId);
  };
  if (!await historicalAudience(at, true)) return { status: 'unavailable' };
  const expiresAtMs = original.expiresAtMs;
  if (at >= expiresAtMs) return { status: 'unavailable' };
  const pairs = new FriendsPairStore({ storage, localProfileId: scope.localProfileId });
  let written = false;
  return storage.transaction(async tx => {
    if (!requireCurrent() || now() >= expiresAtMs) return { status: 'unavailable' };
    const existing = canonicalRecord(await tx.getState(namespace, key));
    const snapshot = await pairs.readPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId);
    const row = snapshot?.pair?.requests?.find(row => row.requestId === scope.requestId &&
      row.senderProfileId === scope.localProfileId && row.recipientProfileId === scope.peerProfileId &&
      row.requestDigest === original.requestDigest);
    const retained = await readFriendsRelationshipRequestFromTransaction(tx, {
      localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId, requestId: scope.requestId,
    });
    if (!row || snapshot.pair.blocked || !await historicalAudience(now(), false) ||
        !await verifiedProof(requestProof, proof, kind, scope, now(),
      verifySenderDevice, verifyRecipientDevice)) {
      return { status: 'unavailable' };
    }
    const pending = row.status === 'pending' && JSON.stringify(retained) === JSON.stringify(requestProof);
    const remotePending = existing && kind === 'withdraw' && row.status === 'withdrawn' &&
      (original.version === 2 || await localRemotePending(tx, scope, original.requestDigest,
        proofDigest, requestProof));
    if (!pending && !remotePending) return { status: 'unavailable' };
    if (existing) {
      if (eventScopeFields.some(field => existing.scope[field] !== scope[field]) || existing.logicalId !== logicalId ||
          existing.kind !== kind ||
          existing.requestDigest !== original.requestDigest || existing.proofDigest !== proofDigest ||
          existing.expiresAtMs !== expiresAtMs ||
          existing.packets.length !== targets.length ||
          existing.packets.some((packet, index) => packet.recipientDeviceId !== targets[index].deviceId ||
            packet.opaqueBearer !== targets[index].opaqueBearer)) return { status: 'conflict' };
      return { status: 'already-staged', packets: existing.packets.map(packet => ({ ...packet,
        ciphertext: Buffer.from(packet.ciphertext, 'base64url') })) };
    }
    if (!pending) return { status: 'unavailable' };
    const packets = [];
    const envelopeIds = new Set();
    const index = canonicalIndex(await tx.getState(indexNamespace, indexKey(scope)));
    if (index.length >= 128) return { status: 'capacity' };
    for (const target of targets) {
      const budgetKey = audienceKey(scope, target.deviceId);
      const prior = await tx.getState(budgetNamespace, budgetKey);
      const countText = prior?.toString('ascii');
      const count = prior === null ? 0 : /^[1-8]$/.test(countText) ? Number(countText) : NaN;
      prior?.fill(0);
      if (!Number.isInteger(count) || count < 0 || count >= maxEventsPerDevice) return { status: 'capacity' };
      const envelopeId = newId();
      if (!hex(envelopeId) || envelopeIds.has(envelopeId)) throw new Error('Invalid preaccept event ID');
      envelopeIds.add(envelopeId);
      const plaintext = encodeEvent({ scope, targetDeviceId: target.deviceId, eventId: envelopeId, proof });
      let ciphertext;
      try { ciphertext = await sealPacket({ tx, scope, target, envelopeId, plaintext }); }
      finally { plaintext.fill(0); }
      if (!Buffer.isBuffer(ciphertext) || ciphertext.length < 2 || ciphertext.length > 3072) {
        throw new Error('Invalid preaccept Signal ciphertext');
      }
      packets.push({ recipientId: scope.peerProfileId, recipientDeviceId: target.deviceId,
        requestId: scope.requestId, envelopeId, opaqueBearer: target.opaqueBearer,
        expiresAtMs, ciphertext: ciphertext.toString('base64url') });
      await tx.putState(budgetNamespace, budgetKey, Buffer.from(String(count + 1), 'ascii'));
    }
    const record = { version: 1, scope, logicalId, kind, requestDigest: original.requestDigest,
      proofDigest, expiresAtMs, packets };
    await tx.insertState(namespace, key, Buffer.from(JSON.stringify(record)));
    await tx.putState(indexNamespace, indexKey(scope), Buffer.from(JSON.stringify([...index, logicalId])));
    if (kind === 'withdraw' && original.version === 2) {
      if (snapshot.pair.friendSinceMs !== null || row.status !== 'pending' ||
          snapshot.pair.revision === Number.MAX_SAFE_INTEGER) throw new Error('V2 sender request is not pending');
      const changedAtMs = now();
      if (!tick(changedAtMs) || changedAtMs < snapshot.pair.changedAtMs ||
          changedAtMs >= row.expiresAtMs) throw new Error('V2 sender withdrawal deadline expired');
      const next = { ...snapshot, pair: { ...snapshot.pair,
        revision: snapshot.pair.revision + 1, changedAtMs,
        requests: snapshot.pair.requests.map(item => item.requestId === row.requestId ?
          { ...item, status: 'withdrawn' } : item) } };
      if (!await pairs.compareAndSetPairFromTransaction(tx, scope.localProfileId,
        scope.peerProfileId, snapshot, next)) throw new Error('V2 sender withdrawal conflict');
    }
    if (!requireCurrent() || now() >= expiresAtMs) throw new Error('Preaccept authority expired before commit');
    written = true;
    return { status: 'staged', packets: packets.map(packet => ({ ...packet,
      ciphertext: Buffer.from(packet.ciphertext, 'base64url') })) };
  }, () => { if (written && (!requireCurrent() || now() >= expiresAtMs)) {
    throw new Error('Preaccept authority expired before commit');
  } });
}

// Used after restart to recover only the exact committed bytes. Callers must
// recheck current Relay grants, roster and each target immediately before send.
async function listStagedPreacceptEvents({ storage, scope, requireCurrent, now = Date.now }) {
  outboxKey(scope, '0'.repeat(64));
  if (typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function') {
    throw new Error('Invalid preaccept event recovery');
  }
  if (!requireCurrent()) return [];
  return storage.transaction(async tx => {
    if (!requireCurrent()) return [];
    const index = canonicalIndex(await tx.getState(indexNamespace, indexKey(scope)));
    const snapshot = await new FriendsPairStore({ storage, localProfileId: scope.localProfileId })
      .readPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId);
    if (!snapshot || snapshot.pair.blocked) return [];
    const rows = [];
    for (const logicalId of index) {
      const record = canonicalRecord(await tx.getState(namespace, outboxKey(scope, logicalId)));
      if (!record || record.logicalId !== logicalId ||
          eventScopeFields.some(field => record.scope[field] !== scope[field])) {
        throw new Error('Incomplete protected preaccept event outbox');
      }
      const current = snapshot.pair.requests.find(row => row.requestId === scope.requestId &&
        row.requestDigest === record.requestDigest && row.senderProfileId === scope.localProfileId &&
        row.recipientProfileId === scope.peerProfileId);
      const at = now();
      const mayRetry = current && (current.status === 'pending' ||
        current.status === 'withdrawn' && (record.kind === 'withdraw' &&
          (current.decisionFloor === 'decision-epoch-v2' ||
            await localRemotePending(tx, scope, record.requestDigest, record.proofDigest))));
      if (mayRetry && tick(at) && at < record.expiresAtMs) rows.push({ logicalId,
        packets: record.packets.map(packet => ({ ...packet, ciphertext: Buffer.from(packet.ciphertext, 'base64url') })) });
    }
    return rows;
  });
}

// Receipt discovery has a narrower purpose than send recovery. An already
// staged event may receive an accepted report after the pair becomes friends;
// that transition must never reopen event submission.
async function listPreacceptReceiptCandidates({ storage, scope, requireCurrent, now = Date.now }) {
  outboxKey(scope, '0'.repeat(64));
  if (typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function') {
    throw new Error('Invalid preaccept receipt recovery');
  }
  if (!requireCurrent()) return [];
  return storage.transaction(async tx => {
    if (!requireCurrent()) return [];
    const index = canonicalIndex(await tx.getState(indexNamespace, indexKey(scope)));
    const snapshot = await new FriendsPairStore({ storage, localProfileId: scope.localProfileId })
      .readPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId);
    if (!snapshot || snapshot.pair.blocked) return [];
    const rows = [];
    for (const logicalId of index) {
      const record = canonicalRecord(await tx.getState(namespace, outboxKey(scope, logicalId)));
      if (!record || record.logicalId !== logicalId ||
          eventScopeFields.some(field => record.scope[field] !== scope[field])) {
        throw new Error('Incomplete protected preaccept receipt audience');
      }
      const current = snapshot.pair.requests.find(row => row.requestId === scope.requestId &&
        row.requestDigest === record.requestDigest && row.senderProfileId === scope.localProfileId &&
        row.recipientProfileId === scope.peerProfileId);
      const at = now();
      const mayReceive = current && (current.status === 'pending' || current.status === 'accepted' ||
        current.status === 'withdrawn' && record.kind === 'withdraw' &&
          (current.decisionFloor === 'decision-epoch-v2' ||
            await localRemotePending(tx, scope, record.requestDigest, record.proofDigest)));
      if (!mayReceive || !tick(at) || at >= record.expiresAtMs) continue;
      for (const packet of record.packets) rows.push({ logicalId, eventId: packet.envelopeId,
        deviceId: packet.recipientDeviceId, expiresAtMs: packet.expiresAtMs });
    }
    return rows;
  });
}

async function readStagedPreacceptEventFromTransaction(tx, scope, logicalId) {
  if (!tx || typeof tx.getState !== 'function') throw new Error('Invalid protected preaccept event reader');
  const record = canonicalRecord(await tx.getState(namespace, outboxKey(scope, logicalId)));
  if (!record || record.logicalId !== logicalId ||
      eventScopeFields.some(field => record.scope[field] !== scope[field])) return null;
  return record;
}

module.exports = { createPreacceptSignalSealer, stagePreacceptEvent, listStagedPreacceptEvents,
  listPreacceptReceiptCandidates, readStagedPreacceptEventFromTransaction,
  plaintextBytes, maxEventsPerDevice };
