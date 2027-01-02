'use strict';

const { createHash } = require('node:crypto');
const { createDMOwnDeviceSync } = require('./dm-own-device-sync.cjs');
const { listCurrentPersistentOwnTransferJobsFromTransaction: listJobs } =
  require('./friends-persistent-own-device-transfer-gate.cjs');
const { listDuePersistentOwnTransferReceipts: due,
  recordPersistentOwnTransferReceiptSent: recordSent } =
  require('./friends-persistent-own-transfer-receipts.cjs');

const hash = value => createHash('sha256').update(value).digest('hex');
const operation = value => hash(value).slice(0, 32);

async function dispatchPersistentOwnTransferReceiptSend({ api, storage, sender, recipient,
  terms, approvalDigest, role, openTransport, transportCurrent, requireCurrent,
  signal, packetTTL, clock = Date.now }) {
  if (!['sender', 'recipient'].includes(role) ||
      !['text-history', 'thumbnail', 'poll', 'checklist'].includes(terms?.category)) return;
  const localDeviceId = sender.deviceId;
  const current = () => !signal.aborted && requireCurrent(terms) === true &&
    clock() < terms.expiresAtMs;
  const scope = () => ({ terms, localDeviceId, approvalDigest, role, nowMs: clock() });
  const liveJob = async tx => current() && await transportCurrent(tx, terms) &&
    (await listJobs(tx, { storage, terms, localDeviceId, requireCurrent, nowMs: clock() }))
      .some(job => job.role === role && job.peerId === terms.peerId &&
        job.episodeId === terms.episodeId);
  const pending = await storage.transaction(async tx =>
    await liveJob(tx) ? due(tx, scope()) : []);
  for (const row of pending.slice(0, 2)) {
    if (!current()) return;
    const phase = role === 'recipient' ? 'applied' : 'ack';
    const payload = { d: approvalDigest, t: row.t, s: row.s, phase };
    const name = `pawtalk-persistent-transfer-receipt:${role}:${row.t}:${row.attempt}`;
    const operationId = operation(name);
    const capture = async tx => await liveJob(tx) &&
      (await due(tx, scope())).some(item => item.t === row.t && item.s === row.s &&
        item.attempt === row.attempt) ? payload : null;
    const engine = createDMOwnDeviceSync({ api, storage, capability: sender, clock,
      contentOutbox: { kind: 'transfer-receipt', keyId: hash(name), requireCurrent: current,
        authorizeData: liveJob, check: current, capture } });
    const state = await engine.readContentProgress();
    if (state.status !== 'progress') return;
    if (state.revision === 1 && !state.accepted && state.expiresAtMs <= clock()) {
      await storage.transaction(async tx => {
        if (await liveJob(tx)) await engine.discardExpiredContentInTransaction(tx, operationId, clock());
      });
      return;
    }
    const expiresAtMs = Math.min(terms.expiresAtMs, sender.context.expiresAtMs,
      recipient.context.expiresAtMs, clock() + packetTTL);
    if (expiresAtMs <= clock()) return;
    if (state.revision === 0 && (await engine.stageContentPacket({ operationId,
      expectedRevision: 0, expiresAtMs })).status !== 'staged') return;
    if (state.revision === 0 || !state.accepted) {
      const transport = await openTransport(sender);
      if (!transport || !current()) return;
      await engine.sendPending({ transport, signal });
    }
    const accepted = await engine.readContentProgress();
    if (accepted.status !== 'progress' || accepted.revision !== 1 || !accepted.accepted) return;
    const advanced = await storage.transaction(async tx => {
      if (!await liveJob(tx)) return false;
      const next = await recordSent(tx, scope(), row.t, row.s, accepted.expiresAtMs);
      if (!next || next.attempt !== row.attempt + 1 ||
          !await engine.retireAcceptedContentInTransaction(tx, operationId)) {
        throw new Error('Protected transfer receipt changed during commit');
      }
      return true;
    });
    if (!advanced) return;
  }
}

module.exports = { dispatchPersistentOwnTransferReceiptSend };
