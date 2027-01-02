'use strict';

const { createHash } = require('node:crypto');
const { listCurrentPersistentOwnTransferJobsFromTransaction: listJobs } =
  require('./friends-persistent-own-device-transfer-gate.cjs');
const { readPersistentOwnTextSendProgressFromTransaction: readProgress } =
  require('./friends-persistent-own-text-send.cjs');
const { recordPersistentOwnTransferAppliedReceipt: recordApplied } =
  require('./friends-persistent-own-transfer-receipts.cjs');

const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const transferId = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const exact = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const operation = value => createHash('sha256').update(value).digest('hex').slice(0, 32);

function createPersistentOwnTextReceipt({ storage, localDeviceId, terms, approvalDigest,
  requireCurrent, clock = Date.now }) {
  const current = () => requireCurrent(terms) === true && clock() < terms.expiresAtMs;
  const scope = () => ({ storage, terms, localDeviceId, requireCurrent, nowMs: clock() });
  async function authorized(tx, body) {
    const payload = body.payload;
    if (!current() || body.kind !== 'transfer-receipt' ||
        !exact(payload, ['d', 't', 's', 'phase']) || payload.phase !== 'applied' ||
        payload.d !== approvalDigest || !transferId(payload.t) || !id(payload.s) ||
        body.expiresAtMs > terms.expiresAtMs) return false;
    const jobs = await listJobs(tx, scope());
    const job = jobs.find(item => item.role === 'sender' && item.peerId === terms.peerId &&
      item.episodeId === terms.episodeId && item.reviewedText &&
      operation(JSON.stringify(['pawtalk-persistent-text-transfer-v1', approvalDigest,
        item.operationId])) === payload.t);
    if (!job) return false;
    const saved = await readProgress(tx, terms, localDeviceId, payload.t);
    return saved?.manifestDigest === payload.s && current();
  }
  async function apply(tx, body) {
    if (!await authorized(tx, body)) return null;
    const payload = body.payload;
    const saved = await recordApplied(tx, { terms, localDeviceId, approvalDigest,
      role: 'sender', nowMs: clock() }, payload.t, payload.s);
    return saved && current() ? 'applied' : null;
  }
  return Object.freeze({ authorized, apply });
}

module.exports = { createPersistentOwnTextReceipt };
