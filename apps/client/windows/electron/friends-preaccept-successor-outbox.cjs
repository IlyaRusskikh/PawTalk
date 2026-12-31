'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { verifyFriendsSignalPreKeyProof } = require('./friends-signal-prekey.cjs');
const { buildVerifiedOrdinaryPreKeyBundle } = require('./friends-signal-prekey-bundle.cjs');
const { verifyVersionedRequest } = require('./friends-request-versioned.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { readFriendsRelationshipRequestFromTransaction } = require('./friends-relationship-proof.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { observeFriendDecisionHostChain, matchFriendDecisionHostChain } = require('./friends-decision-host-chain.cjs');
const { encodeDecisionControlPages } = require('./friends-preaccept-decision-pages.cjs');

const namespace = 'friends-successor-control-v1';
const bearerNamespace = 'friends-successor-bearer-v1';
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).sort().join(',') === [...fields].sort().join(',');
const scopeFields = ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest'];
const savedFields = ['version', 'scope', 'successorDeviceId', 'transferDigest', 'recordDigest',
  'opaqueBearer', 'expiresAtMs', 'packets'];
const packetFields = ['envelopeId', 'ciphertext'];
const intentFields = ['version', 'scope', 'successorDeviceId', 'transferDigest', 'expiresAtMs', 'opaqueBearer'];
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const bearer = value => typeof value === 'string' && Buffer.from(value, 'base64url').length === 32 &&
  Buffer.from(value, 'base64url').toString('base64url') === value;
const keyFor = (scope, successorDeviceId) => createHash('sha256')
  .update('pawtalk-friends-successor-control-v1\0')
  .update(JSON.stringify([...scopeFields.map(field => scope[field]), successorDeviceId])).digest('hex');

function parseSaved(raw) {
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 70000) throw new Error();
    const saved = JSON.parse(raw.toString('utf8'));
    if (!exact(saved, savedFields) || saved.version !== 1 ||
        !exact(saved.scope, scopeFields) || !scopeFields.every(field => hex(saved.scope[field])) ||
        !hex(saved.successorDeviceId) || !hex(saved.transferDigest) || !hex(saved.recordDigest) ||
        !bearer(saved.opaqueBearer) ||
        !Number.isSafeInteger(saved.expiresAtMs) || saved.expiresAtMs <= 0 ||
        !Array.isArray(saved.packets) || saved.packets.length < 1 || saved.packets.length > 16 ||
        !saved.packets.every(packet => exact(packet, packetFields) && hex(packet.envelopeId) &&
          typeof packet.ciphertext === 'string' && packet.ciphertext.length > 0 &&
          packet.ciphertext.length <= 4096 && Buffer.from(packet.ciphertext, 'base64url').toString('base64url') === packet.ciphertext) ||
        new Set(saved.packets.map(packet => packet.envelopeId)).size !== saved.packets.length ||
        !raw.equals(Buffer.from(JSON.stringify(saved)))) throw new Error();
    return saved;
  } catch { throw new Error('Invalid protected successor control outbox'); }
  finally { raw.fill(0); }
}

function result(saved, status) {
  return { status, expiresAtMs: saved.expiresAtMs, opaqueBearer: saved.opaqueBearer,
    packets: saved.packets.map(packet => ({
      envelopeId: packet.envelopeId, ciphertext: Buffer.from(packet.ciphertext, 'base64url'),
    })) };
}

async function readSaved(tx, scope, successorDeviceId) {
  const saved = parseSaved(await tx.getState(namespace, keyFor(scope, successorDeviceId)));
  return saved && scopeFields.every(field => saved.scope[field] === scope[field]) &&
    saved.successorDeviceId === successorDeviceId ? saved : null;
}

async function readBearerIntent(tx, scope, successorDeviceId) {
  const raw = await tx.getState(bearerNamespace, keyFor(scope, successorDeviceId));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 1024) throw new Error();
    const intent = JSON.parse(raw.toString('utf8'));
    if (!exact(intent, intentFields) || intent.version !== 1 ||
        !exact(intent.scope, scopeFields) || !scopeFields.every(field =>
          intent.scope[field] === scope[field] && hex(intent.scope[field])) ||
        intent.successorDeviceId !== successorDeviceId || !hex(successorDeviceId) ||
        !hex(intent.transferDigest) || !Number.isSafeInteger(intent.expiresAtMs) ||
        intent.expiresAtMs <= 0 || !bearer(intent.opaqueBearer) ||
        !raw.equals(Buffer.from(JSON.stringify(intent)))) throw new Error();
    return intent;
  } catch { throw new Error('Invalid protected successor bearer intent'); }
  finally { raw.fill(0); }
}

// Persist the one bearer before asking Host to issue its exact capability.
// If the Host reply is lost, the caller retries that same bearer and expiry.
async function reserveSuccessorControlBearer({ storage, scope, request, requestProof, record,
  successorDeviceId, pinnedLocalRoot, hostDecision, expiresAtMs,
  verifySenderDevice, verifyRecipientDevice, requireCurrent, now = Date.now,
  newBearer = () => randomBytes(32).toString('base64url') }) {
  const at = now();
  if (typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' ||
      !exact(scope, scopeFields) || !scopeFields.every(field => hex(scope[field])) ||
      !hex(successorDeviceId) || record?.pending?.intent?.toDeviceId !== successorDeviceId ||
      !record.pending.requesterAck || request?.version !== 2 ||
      friendsProfileIdForRoot(pinnedLocalRoot) !== scope.localProfileId ||
      requestProof?.senderRoot !== pinnedLocalRoot ||
      request.senderProfileId !== scope.localProfileId || request.recipientProfileId !== scope.peerProfileId ||
      request.requestId !== scope.requestId || request.requestDigest !== scope.requestDigest ||
      !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= at ||
      expiresAtMs > Math.min(request.expiresAtMs, record.pending.intent.expiresAtMs) ||
      !requireCurrent()) return { status: 'unavailable' };
  const verified = await verifyVersionedRequest({ proof: requestProof,
    expectedSenderProfileId: scope.localProfileId, expectedRecipientProfileId: scope.peerProfileId,
    pinnedSenderRoot: pinnedLocalRoot, nowMs: at,
    verifySenderDevice, verifyRecipientDevice });
  if (verified?.status !== 'verified' || JSON.stringify(verified.request) !== JSON.stringify(request) ||
      !(await observeFriendDecisionHostChain({ ...hostDecision, request, record, nowMs: at }))?.matched) {
    return { status: 'unavailable' };
  }
  return storage.transaction(async tx => {
    if (!requireCurrent() || now() >= expiresAtMs ||
        !matchFriendDecisionHostChain({ ...hostDecision, request, record, nowMs: now() })?.matched ||
        JSON.stringify(await readFriendsRelationshipRequestFromTransaction(tx, {
          localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
          requestId: scope.requestId })) !== JSON.stringify(requestProof)) return { status: 'unavailable' };
    const snapshot = await new FriendsPairStore({ storage, localProfileId: scope.localProfileId })
      .readPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId);
    const row = snapshot?.pair?.requests?.find(item => item.requestId === scope.requestId &&
      item.requestDigest === scope.requestDigest && item.senderProfileId === scope.localProfileId &&
      item.recipientProfileId === scope.peerProfileId);
    if (!row || row.status !== 'pending' || snapshot.pair.blocked) return { status: 'unavailable' };
    const prior = await readBearerIntent(tx, scope, successorDeviceId);
    if (prior) return prior.transferDigest === digest(record.pending.intent) &&
      prior.expiresAtMs === expiresAtMs ? { status: 'already-reserved', ...prior } : { status: 'conflict' };
    const opaqueBearer = newBearer();
    if (!bearer(opaqueBearer)) throw new Error('Invalid successor bearer');
    const intent = { version: 1, scope, successorDeviceId,
      transferDigest: digest(record.pending.intent), expiresAtMs, opaqueBearer };
    const bytes = Buffer.from(JSON.stringify(intent));
    try { await tx.insertState(bearerNamespace, keyFor(scope, successorDeviceId), bytes); }
    finally { bytes.fill(0); }
    return { status: 'reserved', ...intent };
  });
}

async function issueReservedSuccessorControl({ storage, mailbox, scope, successorDeviceId,
  request, requestProof, pinnedLocalRoot, record, hostDecision,
  requireCurrent, withCurrent, signal, now = Date.now }) {
  if (typeof storage?.transaction !== 'function' || typeof withCurrent !== 'function' ||
      typeof requireCurrent !== 'function' ||
      typeof mailbox?.issueFriendDecisionSuccessorControl !== 'function' ||
      !exact(scope, scopeFields) || !scopeFields.every(field => hex(scope[field])) ||
      !hex(successorDeviceId) || friendsProfileIdForRoot(pinnedLocalRoot) !== scope.localProfileId ||
      requestProof?.senderRoot !== pinnedLocalRoot ||
      record?.pending?.intent?.toDeviceId !== successorDeviceId ||
      !record.pending.requesterAck || !requireCurrent()) return { status: 'unavailable' };
  if (!(await observeFriendDecisionHostChain({ ...hostDecision, request, record,
    nowMs: now() }))?.matched) return { status: 'unavailable' };
  const intent = await storage.transaction(async tx => {
    const saved = await readBearerIntent(tx, scope, successorDeviceId);
    return saved && saved.transferDigest === digest(record.pending.intent) &&
      saved.expiresAtMs > now() &&
      JSON.stringify(await readFriendsRelationshipRequestFromTransaction(tx, {
        localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
        requestId: scope.requestId })) === JSON.stringify(requestProof) ? saved : null;
  });
  if (!intent) return { status: 'unavailable' };
  const guard = { signal, withSend: async start => {
    const held = await withCurrent(async stillCurrent => {
      if (typeof stillCurrent !== 'function' || !stillCurrent() || !requireCurrent() ||
          now() >= intent.expiresAtMs) throw new Error('Successor authority lost');
      const valid = await storage.transaction(async tx => {
        const saved = await readBearerIntent(tx, scope, successorDeviceId);
        const snapshot = await new FriendsPairStore({ storage, localProfileId: scope.localProfileId })
          .readPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId);
        const row = snapshot?.pair?.requests?.find(item => item.requestId === scope.requestId &&
          item.requestDigest === scope.requestDigest);
        if (!saved || saved.opaqueBearer !== intent.opaqueBearer ||
            saved.transferDigest !== intent.transferDigest || saved.expiresAtMs !== intent.expiresAtMs ||
            !row || row.status !== 'pending' || snapshot.pair.blocked ||
            JSON.stringify(await readFriendsRelationshipRequestFromTransaction(tx, {
              localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
              requestId: scope.requestId })) !== JSON.stringify(requestProof) ||
            !matchFriendDecisionHostChain({ ...hostDecision, request, record, nowMs: now() })?.matched ||
            !stillCurrent() || !requireCurrent()) return false;
        start();
        return true;
      });
      if (!valid) throw new Error('Successor authority changed before issue');
      return true;
    });
    if (held !== true) throw new Error('Successor authority changed before issue');
  } };
  return mailbox.issueFriendDecisionSuccessorControl({ requesterId: scope.localProfileId,
    requestId: scope.requestId, decisionTransfer: record.pending.intent,
    decisionAck: record.pending.requesterAck,
    opaqueBearer: intent.opaqueBearer, expiresAtMs: intent.expiresAtMs }, guard);
}

// Host freshness, the signed original request, the signed handoff/ACK and the
// independent Client pin are checked before the writer starts. The protected
// request and pure Host/chain match are checked again inside that writer.
// This only stages a control transfer; it does not authorize an acceptance or
// ordinary DM. A failed transaction cannot leave a half-created Signal session.
async function stageSuccessorRequestControl({ storage, api, local, route, device, preKeyProof,
  scope, pinnedLocalRoot, requestProof, record, hostDecision, opaqueBearer, expiresAtMs,
  verifySenderDevice, verifyRecipientDevice,
  requireCurrent, now = Date.now, newId }) {
  const at = now();
  if (typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' ||
      !exact(scope, scopeFields) || !scopeFields.every(field => hex(scope[field])) ||
      scope.localProfileId === scope.peerProfileId || local?.profileId !== scope.localProfileId ||
      !hex(local?.deviceId) || friendsProfileIdForRoot(pinnedLocalRoot) !== scope.localProfileId ||
      requestProof?.senderRoot !== pinnedLocalRoot ||
      route?.relayId !== hostDecision?.expectedScope?.relayId ||
      route?.generationId !== hostDecision?.expectedScope?.generationId ||
      !Number.isSafeInteger(at) || at <= 0 || !bearer(opaqueBearer) ||
      typeof newId !== 'function' || !requireCurrent()) return { status: 'unavailable' };
  const verified = await verifyVersionedRequest({ proof: requestProof,
    expectedSenderProfileId: scope.localProfileId, expectedRecipientProfileId: scope.peerProfileId,
    pinnedSenderRoot: pinnedLocalRoot, nowMs: at,
    verifySenderDevice, verifyRecipientDevice });
  const request = verified?.status === 'verified' ? verified.request : null;
  if (request?.version !== 2 || request.requestId !== scope.requestId ||
      request.requestDigest !== scope.requestDigest || request.senderDeviceId !== local.deviceId ||
      !exact(record?.scope, scopeFields) || record.scope.localProfileId !== scope.peerProfileId ||
      record.scope.peerProfileId !== scope.localProfileId ||
      record.scope.requestId !== scope.requestId || record.scope.requestDigest !== scope.requestDigest ||
      !record?.pending?.requesterAck || record.pending.intent?.toDeviceId !== device?.deviceId ||
      hostDecision?.expectedHostSchema !== 2 ||
      !(await observeFriendDecisionHostChain({ ...hostDecision, request, record, nowMs: at }))?.matched) {
    return { status: 'unavailable' };
  }
  const preKey = verifyFriendsSignalPreKeyProof({ proof: preKeyProof, route, device, nowMs: at });
  if (!preKey || preKey.profileId !== scope.peerProfileId ||
      preKey.rosterHead !== record.pending.intent.rosterHead ||
      preKey.deviceId !== record.pending.intent.toDeviceId) return { status: 'unavailable' };
  let bundle, publicKey;
  try { ({ bundle, publicKey } = buildVerifiedOrdinaryPreKeyBundle(api, preKey)); }
  catch { return { status: 'unavailable' }; }
  const transferDigest = digest(record.pending.intent);
  const frame = Buffer.from(JSON.stringify({ version: 1, kind: 'successor-request-transfer',
    requestProof, record }));
  let pages;
  try { ({ pages } = encodeDecisionControlPages({ scope: record.scope, record: frame })); }
  catch { return { status: 'unavailable' }; }
  finally { frame.fill(0); }
  if (!Number.isSafeInteger(expiresAtMs) || expiresAtMs <= at ||
      expiresAtMs > Math.min(request.expiresAtMs, preKey.expiresAtMs,
        record.pending.intent.expiresAtMs)) {
    for (const page of pages) page.fill(0);
    return { status: 'unavailable' };
  }
  const key = keyFor(scope, device.deviceId);
  try { return await storage.transaction(async tx => {
    const time = now();
    if (!requireCurrent() || !Number.isSafeInteger(time) || time >= expiresAtMs ||
        !matchFriendDecisionHostChain({ ...hostDecision, request, record, nowMs: time })?.matched ||
        JSON.stringify(await readFriendsRelationshipRequestFromTransaction(tx, {
          localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
          requestId: scope.requestId })) !== JSON.stringify(requestProof)) return { status: 'unavailable' };
    const snapshot = await new FriendsPairStore({ storage, localProfileId: scope.localProfileId })
      .readPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId);
    const row = snapshot?.pair?.requests?.find(item => item.requestId === scope.requestId &&
      item.requestDigest === scope.requestDigest && item.senderProfileId === scope.localProfileId &&
      item.recipientProfileId === scope.peerProfileId);
    if (!row || row.status !== 'pending' || snapshot.pair.blocked) return { status: 'unavailable' };
    const intent = await readBearerIntent(tx, scope, device.deviceId);
    if (!intent || intent.transferDigest !== transferDigest || intent.opaqueBearer !== opaqueBearer ||
        intent.expiresAtMs !== expiresAtMs) return { status: 'unavailable' };
    const existing = parseSaved(await tx.getState(namespace, key));
    if (existing) return existing.successorDeviceId === device.deviceId &&
        existing.transferDigest === transferDigest && existing.recordDigest === digest(record) &&
        existing.expiresAtMs === expiresAtMs && existing.opaqueBearer === opaqueBearer &&
        scopeFields.every(field => existing.scope[field] === scope[field]) ?
      result(existing, 'already-staged') : { status: 'conflict' };
    const signal = createDMSignalBinding({ api, local,
      peer: { profileId: scope.peerProfileId, deviceId: device.deviceId, publicKey } })(tx);
    if (await signal.hasCurrentSession()) return { status: 'unavailable' };
    await signal.prepareSession(bundle);
    const packets = [];
    for (const page of pages) {
      const envelopeId = newId();
      if (!hex(envelopeId) || packets.some(packet => packet.envelopeId === envelopeId)) {
        throw new Error('Invalid successor control envelope ID');
      }
      const ciphertext = await signal.encryptMessage({ senderProfileId: scope.localProfileId,
        senderDeviceId: local.deviceId, recipientProfileId: scope.peerProfileId,
        recipientDeviceId: device.deviceId, envelopeId }, page);
      if (!Buffer.isBuffer(ciphertext) || ciphertext.length > 3072 ||
          ![api.CiphertextMessageType.PreKey, api.CiphertextMessageType.Whisper].includes(ciphertext[0])) {
        throw new Error('Invalid successor Signal control packet');
      }
      packets.push({ envelopeId, ciphertext: ciphertext.toString('base64url') });
    }
    if (!requireCurrent() || now() >= expiresAtMs ||
        !matchFriendDecisionHostChain({ ...hostDecision, request, record,
          nowMs: now() })?.matched) throw new Error('Successor authority changed before commit');
    const saved = { version: 1, scope, successorDeviceId: device.deviceId,
      transferDigest, recordDigest: digest(record), opaqueBearer, expiresAtMs, packets };
    const bytes = Buffer.from(JSON.stringify(saved));
    try { await tx.insertState(namespace, key, bytes); }
    finally { bytes.fill(0); }
    return result(saved, 'staged');
  }); } finally { for (const page of pages) page.fill(0); }
}

// Every retry fetches the exact ciphertext from SQLCipher. A fresh Host proof
// and the current protected request are required for each page handoff; an
// uncertain HTTPS result never causes another Signal encryption.
async function sendStagedSuccessorRequestControl({ storage, mailbox, scope, successorDeviceId,
  request, requestProof, pinnedLocalRoot, record, hostDecision,
  requireCurrent, withCurrent, signal, now = Date.now }) {
  if (typeof storage?.transaction !== 'function' || typeof withCurrent !== 'function' ||
      typeof requireCurrent !== 'function' || !mailbox?.supportsPreacceptEvents ||
      typeof mailbox.submitOpaqueFriendEvent !== 'function' ||
      !exact(scope, scopeFields) || !scopeFields.every(field => hex(scope[field])) ||
      !hex(successorDeviceId) || friendsProfileIdForRoot(pinnedLocalRoot) !== scope.localProfileId ||
      requestProof?.senderRoot !== pinnedLocalRoot || !requireCurrent()) return { status: 'unavailable' };
  const at = now();
  if (!(await observeFriendDecisionHostChain({ ...hostDecision, request, record, nowMs: at }))?.matched) {
    return { status: 'unavailable' };
  }
  const staged = await storage.transaction(async tx => {
    const saved = await readSaved(tx, scope, successorDeviceId);
    return saved && saved.expiresAtMs > now() && saved.recordDigest === digest(record) &&
      saved.transferDigest === digest(record.pending?.intent) &&
      JSON.stringify(await readFriendsRelationshipRequestFromTransaction(tx, {
        localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
        requestId: scope.requestId })) === JSON.stringify(requestProof) ? saved : null;
  });
  if (!staged) return { status: 'unavailable' };
  const packets = result(staged, 'staged').packets;
  try {
    let sent = 0;
    for (const packet of packets) {
      const current = async start => {
        const held = await withCurrent(async stillCurrent => {
          if (typeof stillCurrent !== 'function' || !stillCurrent() || !requireCurrent() ||
              now() >= staged.expiresAtMs) throw new Error('Successor authority lost');
          const valid = await storage.transaction(async tx => {
            const saved = await readSaved(tx, scope, successorDeviceId);
            const persisted = saved?.packets.find(item => item.envelopeId === packet.envelopeId);
            const snapshot = await new FriendsPairStore({ storage, localProfileId: scope.localProfileId })
              .readPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId);
            const row = snapshot?.pair?.requests?.find(item => item.requestId === scope.requestId &&
              item.requestDigest === scope.requestDigest);
            if (!saved || !persisted || !row || row.status !== 'pending' || snapshot.pair.blocked ||
                saved.opaqueBearer !== staged.opaqueBearer ||
                JSON.stringify(await readFriendsRelationshipRequestFromTransaction(tx, {
                  localProfileId: scope.localProfileId, peerProfileId: scope.peerProfileId,
                  requestId: scope.requestId })) !== JSON.stringify(requestProof) ||
                persisted.ciphertext !== packet.ciphertext.toString('base64url') ||
                !matchFriendDecisionHostChain({ ...hostDecision, request, record, nowMs: now() })?.matched ||
                !stillCurrent() || !requireCurrent()) return false;
            start();
            return true;
          });
          if (!valid) throw new Error('Successor authority changed before send');
          return true;
        });
        if (held !== true) throw new Error('Successor authority changed before send');
      };
      await mailbox.submitOpaqueFriendEvent({ recipientId: scope.peerProfileId,
        recipientDeviceId: successorDeviceId, requestId: scope.requestId,
        envelopeId: packet.envelopeId, opaqueBearer: staged.opaqueBearer,
        expiresAtMs: staged.expiresAtMs, ciphertext: packet.ciphertext },
      { signal, withSend: current });
      sent++;
    }
    return { status: 'submitted', count: sent };
  } finally { for (const packet of packets) packet.ciphertext.fill(0); }
}

module.exports = { reserveSuccessorControlBearer, issueReservedSuccessorControl,
  stageSuccessorRequestControl,
  sendStagedSuccessorRequestControl };
