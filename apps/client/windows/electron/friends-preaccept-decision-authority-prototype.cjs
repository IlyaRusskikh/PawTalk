'use strict';

const { createHash, createPublicKey, verify } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { verifyPreacceptDecisionAckSignature } = require('./friends-preaccept-decision-ack.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

// Shadow evidence only. Existing root-signed acceptance does not consume this
// ledger; no caller may infer an exclusive or globally current decision right.
const namespace = 'friends-preaccept-decision-v1';
const domain = 'pawtalk-friends-preaccept-decision-v1';
const maxTransfers = 16;
const maxBytes = 32 * 1024;
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const tick = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const scopeFields = ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest'];
const genesisFields = ['version', 'scope', 'holderDeviceId', 'holderDeviceKey', 'rosterHead',
  'issuedAtMs', 'expiresAtMs', 'signature'];
const intentFields = ['version', 'scope', 'fromEpoch', 'toEpoch', 'fromDeviceId', 'toDeviceId',
  'toDeviceKey', 'rosterHead', 'predecessor', 'issuedAtMs', 'expiresAtMs', 'signature'];
const confirmFields = ['version', 'scope', 'transferDigest', 'requesterAckDigest',
  'deviceId', 'issuedAtMs', 'signature'];
const closeFields = ['version', 'scope', 'epoch', 'deviceId', 'predecessor', 'issuedAtMs', 'signature'];
const acceptFields = ['version', 'scope', 'epoch', 'deviceId', 'decisionHead',
  'resolutionDigest', 'issuedAtMs', 'signature'];
const recordFields = ['version', 'scope', 'genesis', 'transfers', 'pending', 'closure'];

function validScope(scope) {
  return exact(scope, scopeFields) && scopeFields.every(field => hex(scope[field])) &&
    scope.localProfileId !== scope.peerProfileId;
}
function sameScope(left, right) { return validScope(left) && validScope(right) &&
  scopeFields.every(field => left[field] === right[field]); }
function keyFor(scope) {
  if (!validScope(scope)) throw new Error('Invalid pending decision scope');
  return createHash('sha256').update(domain).update('\x00').update(JSON.stringify(scopeFields.map(field => scope[field]))).digest('hex');
}
function digest(value) { return createHash('sha256').update(JSON.stringify(value)).digest('hex'); }
function publicKey(value, deviceId) {
  if (typeof value !== 'string') return null;
  const raw = Buffer.from(value, 'base64url');
  if (raw.length !== 32 || raw.toString('base64url') !== value ||
      createHash('sha256').update(raw).digest('hex') !== deviceId) return null;
  try { return createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: value } }); }
  catch { return null; }
}
function frame(kind, value) {
  const selected = kind === 'genesis' ? genesisFields : kind === 'transfer' ? intentFields :
    kind === 'confirm' ? confirmFields : kind === 'accept' ? acceptFields : closeFields;
  const values = selected.filter(field => field !== 'signature').map(field => field === 'scope'
    ? JSON.stringify(scopeFields.map(name => value.scope?.[name])) : String(value[field]));
  return signatureFrame(domain, kind, ...values);
}
function verified(kind, value, deviceKey) {
  const fields = kind === 'genesis' ? genesisFields : kind === 'transfer' ? intentFields :
    kind === 'confirm' ? confirmFields : kind === 'accept' ? acceptFields : closeFields;
  if (!exact(value, fields) || value.version !== 1 || !validScope(value.scope) ||
      typeof value.signature !== 'string') return false;
  const signature = Buffer.from(value.signature, 'base64url');
  const key = publicKey(deviceKey, kind === 'genesis' ? value.holderDeviceId :
    kind === 'transfer' ? value.fromDeviceId : value.deviceId);
  return Boolean(key && signature.length === 64 && signature.toString('base64url') === value.signature &&
    verify(null, frame(kind, value), key, signature));
}
function inspectRecord(record, scope) {
  if (!exact(record, recordFields) || record.version !== 1 || !sameScope(record.scope, scope) ||
      !Array.isArray(record.transfers) || record.transfers.length > maxTransfers ||
      !exact(record.genesis, genesisFields) || !sameScope(record.genesis.scope, scope) ||
      !hex(record.genesis.rosterHead) || !tick(record.genesis.issuedAtMs) ||
      !tick(record.genesis.expiresAtMs) || record.genesis.expiresAtMs <= record.genesis.issuedAtMs ||
      !verified('genesis', record.genesis, record.genesis.holderDeviceKey)) {
    throw new Error('Invalid protected pending decision chain');
  }
  let holder = { deviceId: record.genesis.holderDeviceId, deviceKey: record.genesis.holderDeviceKey };
  let epoch = 1;
  let head = digest(record.genesis);
  let headAtMs = record.genesis.issuedAtMs;
  for (const entry of record.transfers) {
    if (!exact(entry, ['intent', 'requesterAck', 'confirmation'])) throw new Error('Invalid protected pending decision transfer');
    const intent = entry.intent;
    const requesterAck = entry.requesterAck;
    const confirmation = entry.confirmation;
    if (!exact(intent, intentFields) || !sameScope(intent.scope, scope) ||
        intent.fromEpoch !== epoch || intent.toEpoch !== epoch + 1 ||
        intent.fromDeviceId !== holder.deviceId || intent.toDeviceId === holder.deviceId ||
        intent.predecessor !== head || !hex(intent.rosterHead) || !tick(intent.issuedAtMs) ||
        !tick(intent.expiresAtMs) || intent.issuedAtMs >= intent.expiresAtMs ||
        intent.expiresAtMs > record.genesis.expiresAtMs || intent.issuedAtMs < headAtMs ||
        !publicKey(intent.toDeviceKey, intent.toDeviceId) || !verified('transfer', intent, holder.deviceKey) ||
        !exact(confirmation, confirmFields) || !sameScope(confirmation.scope, scope) ||
        confirmation.transferDigest !== digest(intent) || confirmation.deviceId !== intent.toDeviceId ||
        confirmation.requesterAckDigest !== digest(requesterAck) ||
        requesterAck?.kind !== 'handoff-ack' || requesterAck.intentDigest !== digest(intent) ||
        requesterAck.fromEpoch !== intent.fromEpoch || requesterAck.toEpoch !== intent.toEpoch ||
        requesterAck.predecessor !== intent.predecessor ||
        !tick(confirmation.issuedAtMs) || confirmation.issuedAtMs < intent.issuedAtMs ||
        confirmation.issuedAtMs < requesterAck.issuedAtMs ||
        confirmation.issuedAtMs >= intent.expiresAtMs ||
        !verified('confirm', confirmation, intent.toDeviceKey)) {
      throw new Error('Invalid protected pending decision transfer');
    }
    holder = { deviceId: intent.toDeviceId, deviceKey: intent.toDeviceKey };
    epoch++;
    head = digest(confirmation);
    headAtMs = confirmation.issuedAtMs;
  }
  if (record.pending !== null) {
    const acknowledged = exact(record.pending, ['intent', 'requesterAck']);
    const intent = acknowledged ? record.pending.intent : record.pending;
    const requesterAck = acknowledged ? record.pending.requesterAck : null;
    if (record.closure !== null || record.transfers.length >= maxTransfers ||
        !exact(intent, intentFields) || !sameScope(intent.scope, scope) ||
        intent.fromEpoch !== epoch || intent.toEpoch !== epoch + 1 ||
        intent.fromDeviceId !== holder.deviceId || intent.toDeviceId === holder.deviceId ||
        intent.predecessor !== head || !hex(intent.rosterHead) || !tick(intent.issuedAtMs) ||
        !tick(intent.expiresAtMs) || intent.issuedAtMs >= intent.expiresAtMs ||
        intent.expiresAtMs > record.genesis.expiresAtMs || intent.issuedAtMs < headAtMs ||
        !publicKey(intent.toDeviceKey, intent.toDeviceId) || !verified('transfer', intent, holder.deviceKey) ||
        (acknowledged && (requesterAck?.kind !== 'handoff-ack' ||
          requesterAck.intentDigest !== digest(intent) || requesterAck.fromEpoch !== intent.fromEpoch ||
          requesterAck.toEpoch !== intent.toEpoch || requesterAck.predecessor !== intent.predecessor))) {
      throw new Error('Invalid protected pending decision handoff');
    }
    return { phase: 'transferring', holder, epoch, head, intent, requesterAck };
  }
  if (record.closure !== null) {
    const closure = record.closure;
    if (!exact(closure, closeFields) || !sameScope(closure.scope, scope) ||
        closure.epoch !== epoch || closure.deviceId !== holder.deviceId || closure.predecessor !== head ||
        !tick(closure.issuedAtMs) || closure.issuedAtMs < headAtMs ||
        closure.issuedAtMs >= record.genesis.expiresAtMs ||
        !verified('close', closure, holder.deviceKey)) {
      throw new Error('Invalid protected pending decision closure');
    }
    return { phase: 'closed', holder, epoch, head: digest(closure) };
  }
  return { phase: 'active', holder, epoch, head };
}
async function load(tx, scope) {
  const raw = await tx.getState(namespace, keyFor(scope));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > maxBytes) throw new Error();
    const record = JSON.parse(raw.toString('utf8'));
    if (!raw.equals(Buffer.from(JSON.stringify(record)))) throw new Error();
    return { record, state: inspectRecord(record, scope) };
  } catch { throw new Error('Invalid protected pending decision state'); }
  finally { raw.fill(0); }
}
async function save(tx, scope, record, insert) {
  const bytes = Buffer.from(JSON.stringify(record));
  try {
    if (bytes.length > maxBytes) throw new Error('Pending decision chain capacity exceeded');
    await tx[insert ? 'insertState' : 'putState'](namespace, keyFor(scope), bytes);
  } finally { bytes.fill(0); }
}
async function applyRequesterAckInTransaction(tx, scope, request, input, current, at) {
  if (!current || !tick(at)) return { status: 'unavailable' };
  const { record, state } = current;
  if (state.phase !== 'transferring' || !request ||
      !inspectShadowDecisionChainForRequest({ request, record }) ||
      !verifyPreacceptDecisionAckSignature({ request, intent: state.intent, proof: input }) ||
      input.issuedAtMs > at || at >= state.intent.expiresAtMs) return { status: 'invalid' };
  if (state.requesterAck) return digest(state.requesterAck) === digest(input) ?
    { status: 'already-recorded', phase: 'transferring' } : { status: 'conflict' };
  const next = { ...record, pending: { intent: state.intent, requesterAck: input } };
  inspectRecord(next, scope);
  await save(tx, scope, next, false);
  return { status: 'recorded', phase: 'transferring', authoritative: false };
}
async function applyShadowRequesterDecisionAckFromTransaction(tx, { scope, request, proof, nowMs }) {
  if (typeof tx?.getState !== 'function' || typeof tx?.putState !== 'function' ||
      !validScope(scope) || !tick(nowMs)) return { status: 'unavailable' };
  return applyRequesterAckInTransaction(tx, scope, request, proof, await load(tx, scope), nowMs);
}
async function transition({ storage, scope, request, requireCurrent, now = Date.now, input, kind }) {
  if (typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' ||
      !validScope(scope) || !tick(now()) || !requireCurrent()) return { status: 'unavailable' };
  return storage.transaction(async tx => {
    if (!requireCurrent()) return { status: 'unavailable' };
    const current = await load(tx, scope);
    const at = now();
    if (!tick(at)) return { status: 'unavailable' };
    if (kind === 'genesis') {
      if (!exact(input, genesisFields) || !sameScope(input.scope, scope) ||
          !verified('genesis', input, input.holderDeviceKey) ||
          input.issuedAtMs > at || at >= input.expiresAtMs) return { status: 'invalid' };
      if (current) return digest(current.record.genesis) === digest(input) ?
        { status: 'already-recorded', phase: current.state.phase } : { status: 'conflict' };
      const record = { version: 1, scope, genesis: input, transfers: [], pending: null, closure: null };
      inspectRecord(record, scope);
      await save(tx, scope, record, true);
      return { status: 'recorded', phase: 'active', authoritative: false };
    }
    if (!current) return { status: 'unavailable' };
    const { record, state } = current;
    if (kind === 'transfer') {
      if (state.phase === 'transferring') return exact(input, intentFields) && digest(state.intent) === digest(input)
        ? { status: 'already-recorded', phase: 'transferring' } : { status: 'conflict' };
      if (state.phase !== 'active' || record.transfers.length >= maxTransfers ||
          !exact(input, intentFields) || !sameScope(input.scope, scope) ||
          input.fromEpoch !== state.epoch || input.toEpoch !== state.epoch + 1 ||
          input.fromDeviceId !== state.holder.deviceId || input.predecessor !== state.head ||
          input.issuedAtMs > at || at >= input.expiresAtMs ||
          !verified('transfer', input, state.holder.deviceKey)) return { status: 'invalid' };
      const next = { ...record, pending: input };
      inspectRecord(next, scope);
      await save(tx, scope, next, false);
      return { status: 'recorded', phase: 'transferring', authoritative: false };
    }
    if (kind === 'ack') {
      return applyRequesterAckInTransaction(tx, scope, request, input, current, at);
    }
    if (kind === 'confirm') {
      const last = record.transfers.at(-1);
      if (state.phase === 'active' && last &&
          inspectShadowDecisionChainForRequest({ request, record }) && exact(input, confirmFields) &&
          digest(last.confirmation) === digest(input)) {
        return { status: 'already-recorded', phase: 'active' };
      }
      if (state.phase !== 'transferring' || !state.requesterAck ||
          !inspectShadowDecisionChainForRequest({ request, record }) ||
          !exact(input, confirmFields) ||
          !sameScope(input.scope, scope) || input.deviceId !== state.intent.toDeviceId ||
          input.transferDigest !== digest(state.intent) || input.issuedAtMs > at ||
          input.requesterAckDigest !== digest(state.requesterAck) ||
          at >= state.intent.expiresAtMs || !verified('confirm', input, state.intent.toDeviceKey)) {
        return { status: 'invalid' };
      }
      const next = { ...record, transfers: [...record.transfers,
        { intent: state.intent, requesterAck: state.requesterAck, confirmation: input }], pending: null };
      inspectRecord(next, scope);
      await save(tx, scope, next, false);
      return { status: 'recorded', phase: 'active', authoritative: false };
    }
    if (kind === 'close') {
      if (state.phase === 'closed' && exact(input, closeFields) && digest(record.closure) === digest(input)) {
        return { status: 'already-recorded', phase: 'closed' };
      }
      if (state.phase !== 'active' || !exact(input, closeFields) || !sameScope(input.scope, scope) ||
          input.epoch !== state.epoch || input.deviceId !== state.holder.deviceId ||
          input.predecessor !== state.head || input.issuedAtMs > at || at >= record.genesis.expiresAtMs ||
          !verified('close', input, state.holder.deviceKey)) return { status: 'invalid' };
      const next = { ...record, closure: input };
      inspectRecord(next, scope);
      await save(tx, scope, next, false);
      return { status: 'recorded', phase: 'closed', authoritative: false };
    }
    return { status: 'invalid' };
  }, () => { if (!requireCurrent()) throw new Error('Pending decision authority lost before commit'); });
}
async function readShadowDecisionEpoch({ storage, scope }) {
  if (typeof storage?.transaction !== 'function' || !validScope(scope)) return null;
  const current = await storage.transaction(tx => load(tx, scope));
  if (!current) return null;
  const { phase, epoch, holder, head } = current.state;
  return Object.freeze({ phase, epoch, holderDeviceId: holder.deviceId, head, authoritative: false });
}
async function readShadowDecisionRecordFromTransaction(tx, scope) {
  const current = await load(tx, scope);
  return current?.record ?? null;
}
// Portable cryptographic check only. Roster freshness, complete audience and
// rollback protection require independent evidence before this can authorize.
function inspectShadowDecisionChainForRequest({ request, record }) {
  if (request?.version !== 2 || request.decisionFloor !== 'decision-epoch-v2' ||
      !hex(request.requestId) || !hex(request.requestDigest) ||
      !hex(request.senderProfileId) || !hex(request.recipientProfileId) ||
      friendsProfileIdForRoot(request.senderRoot) !== request.senderProfileId ||
      !hex(request.recipientDeviceId) || typeof request.recipientDeviceKey !== 'string') return null;
  const scope = { localProfileId: request.recipientProfileId, peerProfileId: request.senderProfileId,
    requestId: request.requestId, requestDigest: request.requestDigest };
  try {
    if (!exact(record, recordFields) || !exact(record.genesis, genesisFields) ||
        record.genesis.holderDeviceId !== request.recipientDeviceId ||
        record.genesis.holderDeviceKey !== request.recipientDeviceKey ||
        record.genesis.issuedAtMs < request.issuedAtMs ||
        record.genesis.expiresAtMs > request.expiresAtMs) return null;
    const state = inspectRecord(record, scope);
    if (record.transfers.some(entry => !verifyPreacceptDecisionAckSignature({ request,
      intent: entry.intent, proof: entry.requesterAck })) ||
        (state.requesterAck && !verifyPreacceptDecisionAckSignature({ request,
          intent: state.intent, proof: state.requesterAck }))) return null;
    return Object.freeze({ phase: state.phase, epoch: state.epoch,
      holderDeviceId: state.holder.deviceId, holderDeviceKey: state.holder.deviceKey,
      head: state.head, authoritative: false });
  } catch { return null; }
}
async function verifyShadowDecisionAccept({ storage, scope, request, input, resolutionDigest, now = Date.now }) {
  if (typeof storage?.transaction !== 'function' || !validScope(scope) || !hex(resolutionDigest) ||
      !exact(input, acceptFields) || !sameScope(input.scope, scope) || !tick(now())) return null;
  const current = await storage.transaction(tx => load(tx, scope));
  if (!current || current.state.phase !== 'active') return null;
  const { record, state } = current;
  if (record.transfers.length && !inspectShadowDecisionChainForRequest({ request, record })) return null;
  const at = now();
  if (!tick(at) || at >= record.genesis.expiresAtMs || input.epoch !== state.epoch ||
      input.deviceId !== state.holder.deviceId || input.decisionHead !== state.head ||
      input.resolutionDigest !== resolutionDigest || input.issuedAtMs > at ||
      input.issuedAtMs >= record.genesis.expiresAtMs ||
      !verified('accept', input, state.holder.deviceKey)) return null;
  return Object.freeze({ bound: true, epoch: state.epoch, deviceId: state.holder.deviceId,
    authoritative: false });
}

module.exports = { prepareShadowDecisionFrame: frame, readShadowDecisionEpoch,
  readShadowDecisionRecordFromTransaction,
  verifyShadowDecisionAccept, inspectShadowDecisionChainForRequest,
  recordShadowDecisionGenesis: input => transition({ ...input, kind: 'genesis' }),
  stageShadowDecisionTransfer: input => transition({ ...input, kind: 'transfer' }),
  applyShadowRequesterDecisionAck: input => transition({ ...input, kind: 'ack' }),
  applyShadowRequesterDecisionAckFromTransaction,
  confirmShadowDecisionTransfer: input => transition({ ...input, kind: 'confirm' }),
  closeShadowDecisionEpoch: input => transition({ ...input, kind: 'close' }) };
