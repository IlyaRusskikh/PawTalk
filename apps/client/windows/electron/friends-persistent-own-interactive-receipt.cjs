'use strict';

const { createHash } = require('node:crypto');
const { listCurrentPersistentOwnTransferJobsFromTransaction: listJobs } =
  require('./friends-persistent-own-device-transfer-gate.cjs');
const { listOwnInteractiveAuthorJobsFromTransaction: listAuthors,
  completeOwnInteractiveAuthorJobFromTransaction: complete } =
  require('./friends-own-interactive-author-jobs.cjs');
const { splitPersistentOwnInteractivePages: split } =
  require('./friends-persistent-own-interactive-pages.cjs');
const { recordPersistentOwnTransferAppliedReceipt: recordApplied,
  readPersistentOwnTransferReceipt: readReceipt,
  recordPersistentOwnInteractiveReceiptProof: recordProof,
  readPersistentOwnInteractiveReceiptProof: readProof } =
  require('./friends-persistent-own-transfer-receipts.cjs');

const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const transferId = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const outcomes = new Set(['applied', 'duplicate', 'history-conflict', 'deleted']);
const exact = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const operation = value => createHash('sha256').update(value).digest('hex').slice(0, 32);

function valid(value) {
  return exact(value, ['d', 't', 's', 'e', 'o']) && [value.d, value.s, value.e].every(id) &&
    transferId(value.t) && outcomes.has(value.o);
}

function createPersistentOwnInteractiveReceipt({ storage, localDeviceId, terms, approvalDigest,
  requireCurrent, clock = Date.now }) {
  const current = () => requireCurrent(terms) === true && clock() < terms.expiresAtMs;
  const scope = () => ({ storage, terms, localDeviceId, requireCurrent, nowMs: clock() });
  async function authorized(tx, body) {
    if (!current() || !['poll', 'checklist'].includes(terms.category) ||
        body.kind !== 'interactive-receipt' || !valid(body.payload) ||
        body.payload.d !== approvalDigest || body.expiresAtMs > terms.expiresAtMs) return false;
    return (await listJobs(tx, scope())).some(job => job.role === 'sender' &&
      job.peerId === terms.peerId && job.episodeId === terms.episodeId) && current();
  }
  async function apply(tx, body) {
    if (!await authorized(tx, body)) return null;
    const payload = body.payload;
    const receiptScope = { terms, localDeviceId, approvalDigest,
      role: 'sender', nowMs: clock() };
    const proofValue = { t: payload.t, s: payload.s, e: payload.e, o: payload.o };
    const previous = await readReceipt(tx, receiptScope, payload.t);
    if (previous) {
      const proof = await readProof(tx, receiptScope, payload.t);
      if (previous.s !== payload.s || JSON.stringify(proof) !== JSON.stringify(proofValue)) return null;
      await recordApplied(tx, receiptScope, payload.t, payload.s);
      return current() ? 'duplicate' : null;
    }
    const jobs = await listAuthors(tx, { profileId: terms.profileId,
      deviceId: localDeviceId, nowMs: clock() });
    const job = jobs.find(candidate => candidate.approval.consentDigest === approvalDigest &&
      candidate.peerId === terms.peerId && candidate.episodeId === terms.episodeId &&
      candidate.body.event.id === payload.e);
    if (!job) return null;
    const t = operation(JSON.stringify(['pawtalk-persistent-interactive-transfer-v1',
      approvalDigest, job.operationId]));
    if (t !== payload.t || job.body.event.id !== payload.e) return null;
    const serialized = split(job, approvalDigest, t);
    if (serialized.manifest.s !== payload.s || !current()) return null;
    if (!await recordProof(tx, receiptScope, proofValue)) return null;
    await recordApplied(tx, receiptScope, payload.t, payload.s);
    await complete(tx, job);
    return current() ? 'applied' : null;
  }
  return Object.freeze({ authorized, apply });
}

module.exports = { createPersistentOwnInteractiveReceipt };
