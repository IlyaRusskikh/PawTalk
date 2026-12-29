'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { exactScope, exactBaseScope } = require('./dm-typing-mutual-control.cjs');
const initiation = require('./dm-typing-initiation.cjs');
const writer = require('./dm-typing-mutual-writer.cjs');
const transport = require('./dm-typing-control-transport.cjs');
const { readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');

const intentSpace = 'typing-stock-intent-v1';
const hex = /^[a-f0-9]{64}$/;

function clear(record) {
  for (const value of [record?.ciphertext, record?.setup, record?.response]) {
    if (Buffer.isBuffer(value)) value.fill(0);
  }
}

function intentKey(base) {
  return createHash('sha256').update('pawtalk-typing-stock-intent-v1\n')
    .update(JSON.stringify(exactBaseScope(base))).digest('hex');
}

// Written before the Signal writer. A crash after its commit can still locate
// the original intent and submit its exact saved ciphertext.
async function claimTypingStockIntent(tx, baseInput, nowMs, expiresAtMs) {
  const base = exactBaseScope(baseInput);
  if (!Number.isSafeInteger(nowMs) || nowMs <= 0 || !Number.isSafeInteger(expiresAtMs) ||
      expiresAtMs <= nowMs) throw new Error('Typing stock intent authority unavailable');
  const key = intentKey(base);
  const raw = await tx.getState(intentSpace, key);
  let prior;
  try {
    if (raw !== null) {
      if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 1024) throw new Error('Invalid typing stock intent');
      prior = JSON.parse(raw.toString('utf8'));
      if (!prior || Object.keys(prior).length !== 4 || prior.version !== 1 ||
          JSON.stringify(prior.base) !== JSON.stringify(base) || !hex.test(prior.intentId) ||
          !Number.isSafeInteger(prior.expiresAtMs) || prior.expiresAtMs <= 0 ||
          !raw.equals(Buffer.from(JSON.stringify(prior)))) throw new Error('Changed typing stock intent');
    }
  } finally { if (Buffer.isBuffer(raw)) raw.fill(0); }
  if (prior && prior.expiresAtMs > nowMs) {
    if (prior.expiresAtMs > expiresAtMs) throw new Error('Typing stock route shortened');
    return prior.intentId;
  }
  const intentId = randomBytes(32).toString('hex');
  const encoded = Buffer.from(JSON.stringify({ version: 1, base,
    intentId, expiresAtMs: Math.min(nowMs + 60_000, expiresAtMs) }));
  try { await tx.putState(intentSpace, key, encoded); }
  finally { encoded.fill(0); }
  return intentId;
}

function stockAuthority({ api, storage, audience, lease, local, peer, pinnedIdentity, baseScope,
  signal, ordinaryIdle, clock }) {
  const base = exactBaseScope(baseScope);
  const route = lease?.context?.route;
  const localSends = local?.profileId === base.senderProfileId && local?.deviceId === base.senderDeviceId &&
    peer?.profileId === base.recipientProfileId && peer?.deviceId === base.recipientDeviceId;
  const localReceives = local?.profileId === base.recipientProfileId && local?.deviceId === base.recipientDeviceId &&
    peer?.profileId === base.senderProfileId && peer?.deviceId === base.senderDeviceId;
  if ((!localSends && !localReceives) || !api?.PublicKey || !(pinnedIdentity instanceof api.PublicKey) ||
      Buffer.from(pinnedIdentity.serialize()).toString('base64url') !== lease?.pin ||
      audience?.storage !== storage || audience.profileId !== local.profileId ||
      audience.peerId !== peer.profileId ||
      audience.episodeId !== base.conversationId || typeof audience.verifyPair !== 'function' ||
      typeof audience.requireCurrent !== 'function' ||
      lease?.context?.localProfileId !== local.profileId || lease.context.localDeviceId !== local.deviceId ||
      lease.context.peerProfileId !== peer.profileId || lease.context.peerDeviceId !== peer.deviceId ||
      lease.context.kind !== undefined || lease.standby ||
      (lease.context.episodeId !== undefined && lease.context.episodeId !== base.conversationId) ||
      lease.context.friendSinceMs !== audience.friendSinceMs ||
      lease.context.pairRevision !== audience.pairRevision ||
      route?.relayId !== base.relayId || route.generationId !== base.generationId ||
      typeof lease.verifyPair !== 'function' || typeof lease.withCurrent !== 'function' ||
      typeof lease.requireCurrent !== 'function' || !Number.isSafeInteger(lease.expiresAtMs) ||
      typeof storage?.transaction !== 'function' || !signal || signal.aborted ||
      typeof ordinaryIdle !== 'function' || typeof clock !== 'function') {
    throw new Error('Unqualified typing stock sender');
  }
  const live = () => !signal.aborted && ordinaryIdle() === true && audience.requireCurrent() === true &&
    lease.requireCurrent() === true && clock() < lease.expiresAtMs;
  const verified = async tx => live() && await audience.verifyPair(tx) === true &&
    await lease.verifyPair(tx) === true && live();
  const protectedStorage = { transaction(work, beforeCommit) {
    return storage.transaction(async tx => {
      if (!await verified(tx)) throw new Error('Typing stock pair authority expired');
      const outcome = await work(tx);
      if (!await verified(tx)) throw new Error('Typing stock pair authority expired');
      return outcome;
    }, () => {
      if (!live()) throw new Error('Typing stock pair authority expired');
      beforeCommit?.();
    });
  } };
  async function withCurrent(work) {
    if (!live()) return null;
    return lease.withCurrent(async () => {
      if (await storage.transaction(verified) !== true || !live()) return null;
      return work(live);
    });
  }
  const bindOrdinary = createDMSignalBinding({ api, local,
    peer: { ...peer, publicKey: pinnedIdentity } });
  function sendReady() {
    if (!live()) throw new Error('Typing stock authority expired');
    const authenticated = readAuthenticatedDirectMailboxRoute(lease.mailbox,
      local.profileId, local.deviceId, 'send');
    if (!authenticated || ['origin', 'relayId', 'generationId', 'tlsFingerprint']
      .some(field => authenticated[field] !== route[field])) throw new Error('Typing stock route changed');
  }
  const dispatch = { mailbox: lease.mailbox, route, withCurrent,
    requireAuthority: live, signal, clock };
  return { api, base, local, localSends, localReceives, lease, live, sendReady,
    bindOrdinary, protectedStorage, dispatch };
}

async function startTypingStockInitiation(options) {
  const authority = stockAuthority(options);
  const { api, base, local, localSends, lease, live, sendReady,
    bindOrdinary, protectedStorage, dispatch } = authority;
  if (!localSends) throw new Error('Typing stock direction unavailable');
  sendReady();
  const intentId = await dispatch.withCurrent(() => protectedStorage.transaction(tx =>
    claimTypingStockIntent(tx, base, dispatch.clock(), lease.expiresAtMs)));
  if (!intentId) throw new Error('Typing stock authority expired');
  const input = { api, storage: protectedStorage, baseScope: base, bindOrdinary: tx => bindOrdinary(tx),
    requireCurrent: live, controlExpiresAtMs: lease.expiresAtMs };
  const prepared = await initiation.prepareInitiation(input, local, intentId, dispatch.clock());
  clear(prepared);
  return transport.submitPreparedTypingInitiation({ input, intentId, ...dispatch });
}

// Advances one exact phase already allowed by the protected initiation slot.
// Caller scheduling still gives ordinary messages/receipts/uploads priority.
function createTypingStockSender({ scope: scopeInput, ...options }) {
  const scope = exactScope(scopeInput);
  const base = exactBaseScope(Object.fromEntries(Object.entries(scope).filter(([key]) => key !== 'sessionId')));
  const authority = stockAuthority({ ...options, baseScope: base });
  const { api, local, localSends, lease, live, sendReady,
    bindOrdinary, protectedStorage, dispatch } = authority;
  const bindTyping = createDMSignalBinding({ api, local,
    peer: { ...options.peer, publicKey: options.pinnedIdentity }, isolatedTyping: {
      sessionId: scope.sessionId, conversationId: scope.conversationId, phase: 'setup',
      relayId: scope.relayId, generationId: scope.generationId,
      qualificationDigest: '0'.repeat(64),
    } });
  const input = () => ({ api, storage: protectedStorage, scope,
    bindOrdinary: tx => bindOrdinary(tx), bindTyping: tx => bindTyping(tx),
    pinnedIdentity: options.pinnedIdentity, nowMs: dispatch.clock(),
    controlExpiresAtMs: lease.expiresAtMs, requireCurrent: live });
  return Object.freeze({
    async advance(phase) {
      if (localSends ? !['setup', 'confirm'].includes(phase) : !['offer', 'response'].includes(phase)) {
        throw new Error('Typing stock phase unavailable');
      }
      sendReady();
      const active = await dispatch.withCurrent(() => protectedStorage.transaction(tx =>
        initiation.readActiveInitiationFromTransaction(tx, base, dispatch.clock())));
      if (!active || JSON.stringify(active) !== JSON.stringify(scope)) throw new Error('Typing stock initiation unavailable');
      if (phase === 'offer') clear(await writer.prepareOffer(input(), local, dispatch.clock()));
      else if (phase === 'setup') clear(await writer.prepareSetup(input()));
      return transport.submitPreparedTypingControl({ input: input(), phase, ...dispatch });
    },
  });
}

module.exports = { claimTypingStockIntent, startTypingStockInitiation, createTypingStockSender };
