'use strict';

const { createHash } = require('node:crypto');
const { createDMOwnDeviceSync } = require('./dm-own-device-sync.cjs');

const hash = value => createHash('sha256').update(value).digest('hex');
const operation = value => hash(value).slice(0, 32);

async function dispatchPersistentOwnInteractiveReceipts({ api, storage, sender, recipient,
  terms, inbox, interactiveAuthor, transportCurrent, openTransport,
  signal, requireCurrent, packetTTL, clock = Date.now }) {
  if (!['poll', 'checklist'].includes(terms?.category) || !inbox ||
      typeof interactiveAuthor?.forStorage !== 'function' ||
      typeof interactiveAuthor?.requestFreshness !== 'function') return;
  const current = () => !signal.aborted && requireCurrent(terms) === true &&
    clock() < terms.expiresAtMs;
  const pending = await storage.transaction(async tx =>
    await transportCurrent(tx, terms) ? inbox.pendingReceipts(tx) : []);
  for (const receipt of pending.slice(0, 2)) {
    if (!current()) return;
    await interactiveAuthor.requestFreshness({ storage, ...inbox.freshness(receipt.t),
      signal, requireCurrent: current });
    if (!current()) return;
    const name = `pawtalk-persistent-interactive-receipt:${receipt.t}:${receipt.attempt}`;
    const operationId = operation(name);
    const { attempt, ...payload } = receipt;
    const fences = new WeakMap();
    const capture = async tx => {
      if (!current() || !await transportCurrent(tx, terms) ||
          !(await inbox.pendingReceipts(tx)).some(item => JSON.stringify(item) === JSON.stringify(receipt))) return null;
      const fence = await interactiveAuthor.forStorage(storage).authorizeEpisode(tx, inbox.freshness(receipt.t));
      if (typeof fence !== 'function' || !fence()) return null;
      fences.set(tx, fence);
      return payload;
    };
    const engine = createDMOwnDeviceSync({ api, storage, capability: sender, clock,
      contentOutbox: { kind: 'interactive-receipt', keyId: hash(name), requireCurrent: current,
        authorizeData: async tx => await capture(tx) !== null,
        check: tx => fences.get(tx)?.() === true && current(), capture } });
    const state = await engine.readContentProgress();
    if (state.status !== 'progress') return;
    if (state.revision === 1 && !state.accepted && state.expiresAtMs <= clock()) {
      await storage.transaction(async tx => {
        if (await transportCurrent(tx, terms))
          await engine.discardExpiredContentInTransaction(tx, operationId, clock());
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
    const retired = await storage.transaction(async tx => {
      if (!current() || !await transportCurrent(tx, terms)) return false;
      if (!await inbox.markReceiptSent(tx, receipt, accepted.expiresAtMs) ||
          !await engine.retireAcceptedContentInTransaction(tx, operationId)) {
        throw new Error('Protected original-author receipt changed during commit');
      }
      return true;
    });
    if (!retired) return;
  }
}

module.exports = { dispatchPersistentOwnInteractiveReceipts };
