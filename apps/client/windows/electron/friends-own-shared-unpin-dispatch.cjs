'use strict';

const { createDMOwnDeviceSync } = require('./dm-own-device-sync.cjs');
const { readOwnDeviceSyncAuthority } = require('./friends-own-device-sync-authority.cjs');
const { readCurrentOwnSharedUnpinGrantFromTransaction, ownSharedUnpinJobApproval } = require('./friends-own-shared-unpin-approval.cjs');
const { listOwnSharedUnpinJobsFromTransaction } = require('./friends-own-shared-unpin-jobs.cjs');
const { matchesOwnSharedUnpinCapability, listOwnSharedUnpinReceiptsFromTransaction } = require('./dm-own-shared-unpin.cjs');

const batch = 4;

function page(items, after, key) {
  const start = after ? items.findIndex(item => key(item) > after) : 0;
  const ordered = start > 0 ? items.slice(start).concat(items.slice(0, start)) : items;
  return ordered.slice(0, batch);
}

async function dispatchFriendsOwnSharedUnpin({ api, storage, sender, recipient, signal, requireCurrent, openTransport,
  progress, packetTTL, authorizeEpisode, clock = Date.now }) {
  const outbound = readOwnDeviceSyncAuthority(sender);
  const inbound = readOwnDeviceSyncAuthority(recipient);
  if (!outbound || !inbound || sender.role !== 'sender' || recipient.role !== 'recipient' || typeof authorizeEpisode !== 'function') return;
  const current = () => !signal.aborted && requireCurrent() === true && outbound.current() && inbound.current();
  if (!current()) return;
  const { profileId, rosterHead } = sender.context;
  let observedAt = 0;
  const work = action => outbound.withCurrent(() => storage.transaction(async tx => {
    const nowMs = clock();
    if (!current() || !Number.isSafeInteger(nowMs) || nowMs <= 0 || nowMs < observedAt) return null;
    observedAt = nowMs;
    const grant = await readCurrentOwnSharedUnpinGrantFromTransaction(tx, { profileId, deviceId: sender.deviceId, rosterHead, nowMs });
    if (!matchesOwnSharedUnpinCapability(grant, sender.context, sender.role) ||
        !matchesOwnSharedUnpinCapability(grant, recipient.context, recipient.role) || !current()) return null;
    return action(tx, grant, nowMs);
  }));
  const pending = await work(async (tx, grant, nowMs) => ({ grant, nowMs,
    jobs: await listOwnSharedUnpinJobsFromTransaction(tx, { approval: ownSharedUnpinJobApproval(grant), nowMs }),
    receipts: await listOwnSharedUnpinReceiptsFromTransaction(tx, grant, nowMs) }));
  if (!pending || !current()) return;
  const { grant, nowMs, jobs, receipts } = pending;
  function engine(capability, candidate = {}) {
    return createDMOwnDeviceSync({ api, storage, capability, clock, sharedUnpin: { grant, ...candidate, requireCurrent: current, authorizeEpisode } });
  }

  let send;
  async function submit(candidate, expiresAtMs) {
    if (!current() || clock() >= expiresAtMs) return;
    const outgoing = engine(sender, candidate);
    const staged = await outgoing.stageSharedUnpin(expiresAtMs);
    if (!['staged', 'already-staged'].includes(staged.status) || (await outgoing.readSharedUnpinSubmission()).status !== 'queued' || !current()) return;
    send ??= await openTransport(sender);
    if (send) await outgoing.sendPending({ transport: send, signal });
  }
  // Receipt candidates exist only after the recipient transaction applies the
  // exact event (or finds it already applied). Relay acceptance cannot create one.
  for (const receipt of page(receipts, progress.receiptAfter, item => item.receipt.operationId)) {
    progress.receiptAfter = receipt.receipt.operationId;
    await submit({ receipt }, receipt.receipt.expiresAtMs);
  }
  for (const job of page(jobs, progress.jobAfter, item => item.operationId)) {
    progress.jobAfter = job.operationId;
    const deadline = job.createdAtMs + Math.min(packetTTL, Number.MAX_SAFE_INTEGER - job.createdAtMs);
    const expiresAtMs = job.expectedReceipt?.expiresAtMs ?? Math.min(job.expiresAtMs, deadline);
    if (expiresAtMs > nowMs) await submit({ job }, expiresAtMs);
  }
  if (!current()) return;
  const transport = await openTransport(recipient);
  if (!transport || !current()) return;
  const incoming = engine(recipient);
  const cursor = progress.receiveTransport === transport ? progress.receiveCursor ?? null : null;
  const { items, nextCursor } = await transport.pending(cursor, { signal });
  for (const reference of items) {
    if (!current()) return;
    await incoming.receive({ reference, transport, signal });
  }
  progress.receiveTransport = transport;
  progress.receiveCursor = nextCursor !== cursor ? nextCursor : null;
}

module.exports = { dispatchFriendsOwnSharedUnpin };
