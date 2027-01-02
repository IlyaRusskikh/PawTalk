'use strict';

const { createHash } = require('node:crypto');
const { inspectShadowDecisionChainForRequest } = require('./friends-preaccept-decision-authority-prototype.cjs');
const { inspectF7DecisionChainForRequest } = require('./friends-preaccept-transfer-submission-v7.cjs');

// Independent Client credential slot, outside the DM SQLCipher snapshot. This
// detects a local DM-state rollback; it is not a network freshness witness.
const queues = new WeakMap();
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
function slot(request) {
  if (request?.version !== 2 || request.decisionFloor !== 'decision-epoch-v2' ||
      ![request.requestId, request.requestDigest, request.senderProfileId,
        request.recipientProfileId].every(hex)) throw new Error('Invalid decision checkpoint request');
  return 'pawtalk:friends:decision-head:v1:' + createHash('sha256').update(JSON.stringify([
    request.requestId, request.requestDigest, request.senderProfileId,
    request.recipientProfileId])).digest('hex');
}
function parse(raw) {
  if (raw === null) return null;
  if (typeof raw !== 'string' || Buffer.byteLength(raw) > 2048) throw new Error('Invalid pinned decision checkpoint');
  let value;
  try { value = JSON.parse(raw); } catch { throw new Error('Invalid pinned decision checkpoint'); }
  if (value?.version === 4) {
    if (Object.keys(value).sort().join(',') !== 'epoch,head,originProtocol,phase,version' ||
        value.originProtocol !== 7 || value.phase !== 'active' ||
        !Number.isSafeInteger(value.epoch) || value.epoch < 1 || value.epoch > 17 ||
        !hex(value.head) || JSON.stringify(value) !== raw)
      throw new Error('Invalid pinned decision checkpoint');
    return value;
  }
  if (value?.version === 3) {
    if (Object.keys(value).sort().join(',') !== 'operationDigest,phase,prior,version' ||
        value.phase !== 'prepared' || !hex(value.operationDigest) ||
        !(value.prior === null || (value.prior?.version === 2 &&
          parse(JSON.stringify(value.prior))?.version === 2)) ||
        JSON.stringify(value) !== raw) throw new Error('Invalid pinned decision checkpoint');
    return value;
  }
  const legacy = value?.version === 1 && Object.keys(value).sort().join(',') ===
    'epoch,head,pendingDigest,phase,version';
  const current = value?.version === 2 && Object.keys(value).sort().join(',') ===
    'ackDigest,epoch,head,pendingDigest,phase,version';
  if ((!legacy && !current) || !Number.isSafeInteger(value.epoch) || value.epoch < 1 ||
      !hex(value.head) || !['active', 'transferring', 'closed'].includes(value.phase) ||
      !(value.pendingDigest === null || hex(value.pendingDigest)) ||
      (current && !(value.ackDigest === null || hex(value.ackDigest))) ||
      (current && value.phase !== 'transferring' && value.ackDigest !== null) ||
      (value.phase === 'transferring') !== (value.pendingDigest !== null) ||
      JSON.stringify(value) !== raw) throw new Error('Invalid pinned decision checkpoint');
  return legacy ? { ...value, ackDigest: null } : value;
}
function projection(chain, record) {
  const intent = record.pending?.intent ?? record.pending;
  return { version: 2, epoch: chain.epoch, head: chain.head, phase: chain.phase,
    pendingDigest: intent === null ? null : createHash('sha256').update(JSON.stringify(intent)).digest('hex'),
    ackDigest: record.pending?.requesterAck ? createHash('sha256').update(
      JSON.stringify(record.pending.requesterAck)).digest('hex') : null };
}
function extendsPinned(previous, next, record) {
  if (!previous) return true;
  if (previous.phase === 'closed') return next.phase === 'closed' &&
    next.epoch === previous.epoch && next.head === previous.head;
  if (next.epoch < previous.epoch || next.epoch > previous.epoch + 16) return false;
  if (next.epoch === previous.epoch) {
    if (next.head !== previous.head) return false;
    if (previous.phase === 'transferring') return next.phase === 'transferring' &&
      next.pendingDigest === previous.pendingDigest &&
      (previous.ackDigest === null || next.ackDigest === previous.ackDigest);
    return next.phase === 'active' || next.phase === 'transferring';
  }
  const priorIndex = previous.epoch - 1;
  const priorHead = priorIndex === 0 ? createHash('sha256').update(JSON.stringify(record.genesis)).digest('hex') :
    createHash('sha256').update(JSON.stringify(record.transfers[priorIndex - 1]?.confirmation)).digest('hex');
  if (priorHead !== previous.head) return false;
  if (previous.phase === 'transferring' &&
      createHash('sha256').update(JSON.stringify(record.transfers[priorIndex]?.intent)).digest('hex') !==
      previous.pendingDigest) return false;
  if (previous.phase === 'transferring' && previous.ackDigest !== null &&
      createHash('sha256').update(JSON.stringify(record.transfers[priorIndex]?.requesterAck)).digest('hex') !==
      previous.ackDigest) return false;
  return true;
}
class FriendsPreacceptDecisionCheckpoint {
  #credentials;
  constructor(credentials) {
    if (typeof credentials?.load !== 'function' || typeof credentials?.save !== 'function') {
      throw new Error('Invalid independent decision checkpoint store');
    }
    this.#credentials = credentials;
  }
  async observe({ request, record }) {
    const key = slot(request);
    const chain = inspectShadowDecisionChainForRequest({ request, record });
    if (!chain) return { decision: 'invalid-chain', authoritative: false };
    const byKey = queues.get(this.#credentials) ?? new Map();
    queues.set(this.#credentials, byKey);
    const previousTask = byKey.get(key) ?? Promise.resolve();
    const task = previousTask.catch(() => {}).then(async () => {
      const prior = parse(await this.#credentials.load(key, { required: true }));
      if (prior?.version === 4) return { decision: 'version-downgrade', authoritative: false };
      if (prior?.phase === 'prepared') return { decision: 'commit-ambiguous', authoritative: false };
      const next = projection(chain, record);
      if (!extendsPinned(prior, next, record)) return { decision: 'rollback-or-fork', authoritative: false };
      if (JSON.stringify(prior) !== JSON.stringify(next)) await this.#credentials.save(key, JSON.stringify(next));
      return { decision: 'observed', epoch: next.epoch, phase: next.phase,
        head: next.head, authoritative: false };
    });
    byKey.set(key, task);
    try { return await task; } finally { if (byKey.get(key) === task) byKey.delete(key); }
  }
  async observeF7({ request, record }) {
    const key = slot(request);
    const chain = inspectF7DecisionChainForRequest({ request, record });
    if (!chain) return { decision: 'invalid-chain', authoritative: false };
    const byKey = queues.get(this.#credentials) ?? new Map();
    queues.set(this.#credentials, byKey);
    const previousTask = byKey.get(key) ?? Promise.resolve();
    const task = previousTask.catch(() => {}).then(async () => {
      const prior = parse(await this.#credentials.load(key, { required: true }));
      if (prior && prior.version !== 4) return { decision: 'version-downgrade', authoritative: false };
      if (prior && (chain.epoch < prior.epoch ||
          (prior.epoch === 1 ? createHash('sha256').update(JSON.stringify(record.genesis.proof)).digest('hex') :
            createHash('sha256').update(JSON.stringify(record.transfers[prior.epoch - 2]?.confirmation)).digest('hex')) !== prior.head))
        return { decision: 'rollback-or-fork', authoritative: false };
      const next = { version: 4, originProtocol: 7, epoch: chain.epoch,
        head: chain.head, phase: 'active' };
      if (JSON.stringify(prior) !== JSON.stringify(next)) await this.#credentials.save(key, JSON.stringify(next));
      return { decision: 'observed', epoch: next.epoch, phase: next.phase,
        head: next.head, authoritative: false };
    });
    byKey.set(key, task);
    try { return await task; } finally { if (byKey.get(key) === task) byKey.delete(key); }
  }
  // The marker is durable before the protected writer may commit a requester
  // ACK. A lost response is intentionally ambiguous until exact protected
  // receipt and chain evidence are checked by the caller.
  async prepareHandoffAck({ request, record, operationDigest }) {
    const key = slot(request);
    if (!hex(operationDigest)) throw new Error('Invalid handoff operation');
    const chain = inspectShadowDecisionChainForRequest({ request, record });
    if (!chain || chain.phase !== 'transferring' || record.pending?.requesterAck) {
      return { decision: 'invalid-chain', authoritative: false };
    }
    const byKey = queues.get(this.#credentials) ?? new Map();
    queues.set(this.#credentials, byKey);
    const previousTask = byKey.get(key) ?? Promise.resolve();
    const task = previousTask.catch(() => {}).then(async () => {
      const prior = parse(await this.#credentials.load(key, { required: true }));
      if (prior?.phase === 'prepared') return { decision: 'commit-ambiguous', authoritative: false };
      const before = projection(chain, record);
      if (JSON.stringify(prior) !== JSON.stringify(before)) {
        return { decision: 'unverified-prior', authoritative: false };
      }
      await this.#credentials.save(key, JSON.stringify({ version: 3, phase: 'prepared',
        prior, operationDigest }));
      return { decision: 'prepared', prior: before, authoritative: false };
    });
    byKey.set(key, task);
    try { return await task; } finally { if (byKey.get(key) === task) byKey.delete(key); }
  }
  // Only call after reading and verifying the exact protected receipt from
  // SQLCipher. Missing or mismatched evidence keeps the independent marker.
  async finalizeHandoffAck({ request, record, operationDigest, receiptVerified }) {
    const key = slot(request);
    if (!hex(operationDigest) || receiptVerified !== true) {
      return { decision: 'commit-ambiguous', authoritative: false };
    }
    const chain = inspectShadowDecisionChainForRequest({ request, record });
    if (!chain || chain.phase !== 'transferring' || !record.pending?.requesterAck) {
      return { decision: 'commit-ambiguous', authoritative: false };
    }
    const byKey = queues.get(this.#credentials) ?? new Map();
    queues.set(this.#credentials, byKey);
    const previousTask = byKey.get(key) ?? Promise.resolve();
    const task = previousTask.catch(() => {}).then(async () => {
      const marker = parse(await this.#credentials.load(key, { required: true }));
      const next = projection(chain, record);
      if (marker?.version !== 3 || marker.phase !== 'prepared' ||
          marker.operationDigest !== operationDigest ||
          !extendsPinned(marker.prior, next, record) ||
          marker.prior?.phase !== 'transferring' ||
          next.pendingDigest !== marker.prior.pendingDigest ||
          marker.prior.ackDigest !== null || next.ackDigest === null) {
        return { decision: 'commit-ambiguous', authoritative: false };
      }
      await this.#credentials.save(key, JSON.stringify(next));
      return { decision: 'finalized', epoch: next.epoch, head: next.head, authoritative: false };
    });
    byKey.set(key, task);
    try { return await task; } finally { if (byKey.get(key) === task) byKey.delete(key); }
  }
}
module.exports = { FriendsPreacceptDecisionCheckpoint };
